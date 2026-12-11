"""SIDE-12 and SIDE-13 (issue #57): several processes open the same new vault file at the same moment.

Each round, OPENERS real processes (``subprocess`` with ``sys.executable``, this process's environment and its import path)
open one new file on a shared start signal. Before the repair some of them failed with
``OperationalError: database is locked`` (raised by ``PRAGMA journal_mode = WAL`` in ``_configure_db``,
SIDE-12) and, rarely, with a ``VaultIntegrityError`` for a file nobody edited (SIDE-13).

Rounds: as many as fit in ROUND_SECONDS (at most MAX_ROUNDS) per mode; the count is in the assertion
message and in the dictionary ``run_rounds`` returns. Each mode is bounded to about 60 seconds.
"""
from __future__ import annotations

import json
import os
import shutil
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

import pytest

import kibisis.vault as vault_module
from kibisis import SQLiteMemoryVault

CHILD = Path(__file__).with_name("_fix_side_race_child.py")
PASS = "side race passphrase (test only)"  # the same throwaway string as in the child
OPENERS = 6
MAX_ROUNDS = 60
ROUND_SECONDS = 25.0
HARD_LIMIT = 55.0


LEGACY_FIXTURE = Path(__file__).parent / "fixtures" / "vault-0.1.0a5-fallback.sqlite"


def run_rounds(work: Path, mode: str, *, seconds: float = ROUND_SECONDS, max_rounds: int = MAX_ROUNDS) -> dict:
    """Run the race and return ``{"rounds", "opens", "ok", "locked", "integrity", "duplicate", "other", ...}``.

    ``mode``: ``plain`` or ``cipher`` (a new file each round), or ``legacy`` (each round's file is a copy of
    the 0.1.0a5 fixture, so the openers race on the schema and integrity migration)."""
    work.mkdir(parents=True, exist_ok=True)
    began = time.monotonic()
    children = [
        subprocess.Popen(
            [sys.executable, str(CHILD), str(work), str(index), mode, str(max_rounds)],
            # The openers import kibisis the way this process does: CI runs from src/ without installing.
            env=dict(os.environ, PYTHONPATH=os.pathsep.join(p for p in sys.path if p)),
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        for index in range(OPENERS)
    ]
    outcomes = []
    rounds = 0
    try:
        while not all((work / f"ready-{index}").exists() for index in range(OPENERS)):
            if time.monotonic() - began > 30 or any(child.poll() is not None for child in children):
                raise RuntimeError("the opener processes did not start")
            time.sleep(0.01)
        racing_since = time.monotonic()
        for number in range(max_rounds):
            if time.monotonic() - racing_since > seconds:
                break
            if mode == "legacy":
                shutil.copyfile(LEGACY_FIXTURE, work / f"v-{number}.sqlite")
            (work / f"go-{number}").touch()
            done = [work / f"done-{number}-{index}" for index in range(OPENERS)]
            while not all(path.exists() for path in done):
                if time.monotonic() - began > HARD_LIMIT:
                    raise RuntimeError(f"round {number} did not finish inside the time limit")
                time.sleep(0.002)
            outcomes.extend(json.loads(path.read_text(encoding="utf-8")) for path in done)
            rounds += 1
    finally:
        (work / "stop").touch()
        for child in children:
            try:
                child.wait(timeout=10)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
    failed = [o for o in outcomes if o["outcome"] != "ok"]
    locked = [o for o in failed if "database is locked" in o["outcome"]]
    integrity = [o for o in failed if o["outcome"].startswith("VaultIntegrityError")]
    duplicate = [o for o in failed if "duplicate column name" in o["outcome"]]
    return {
        "rounds": rounds,
        "opens": len(outcomes),
        "ok": len(outcomes) - len(failed),
        "locked": len(locked),
        "integrity": len(integrity),
        "duplicate": len(duplicate),
        "other": len(failed) - len(locked) - len(integrity) - len(duplicate),
        "slowest": max((o["seconds"] for o in outcomes), default=0.0),
        "samples": sorted({o["outcome"] for o in failed})[:5],
    }


@pytest.fixture(params=["plain", "cipher"])
def mode(request, monkeypatch):
    for name in ("KIBISIS_PASSPHRASE", "KIBISIS_PASSPHRASE_FILE", "KIBISIS_VERIFICATION_QUORUM", "KIBISIS_REQUIRE_FIPS"):
        monkeypatch.delenv(name, raising=False)
    if request.param == "plain":
        monkeypatch.setattr(vault_module, "sqlcipher3", sqlite3)
        monkeypatch.setattr(vault_module, "_sqlcipher_available", lambda: False)
        monkeypatch.setenv("KIBISIS_ALLOW_PLAINTEXT", "1")
    else:
        pytest.importorskip("sqlcipher3")
    return request.param


def test_fix_side12_side13_racing_first_opens_of_a_new_vault_all_succeed(tmp_path, mode):
    """Every one of the racing first opens succeeds: none reports ``database is locked`` (SIDE-12), none
    reports an integrity error for a file nobody edited (SIDE-13), and none fails in another way (a
    ``duplicate column name`` from racing schema setup would be counted there). Afterwards every file
    opens again in this process and holds one salt and one vault_id."""
    counts = run_rounds(tmp_path / "race", mode)
    assert counts["rounds"] >= 3, counts
    assert counts["opens"] == counts["rounds"] * OPENERS, counts
    assert (counts["locked"], counts["integrity"], counts["duplicate"], counts["other"]) == (0, 0, 0, 0), counts
    for number in range(counts["rounds"]):
        vault = SQLiteMemoryVault(str(tmp_path / "race" / f"v-{number}.sqlite"), passphrase=PASS, auto_gate=False)
        try:
            assert vault.verify_audit_chain()
            rows = vault._conn.execute(
                "SELECT key, count(*) FROM vault_meta WHERE key IN ('kdf_salt', 'vault_id') GROUP BY key"
            ).fetchall()
            assert sorted((str(r[0]), r[1]) for r in rows) == [("kdf_salt", 1), ("vault_id", 1)]
        finally:
            vault.close()


def test_fix_57_racing_opens_of_a_not_yet_migrated_vault_all_succeed(tmp_path, monkeypatch):
    """Issue #57, the other half: the racing openers find a vault written by 0.1.0a5 (the project's legacy
    fixture, opened without SQLCipher), so each has columns to add and integrity records to write. Every open
    succeeds: no ``duplicate column name``, no ``database is locked``, no integrity error. Afterwards each
    file opens again, its journal verifies, and it holds one vault_id."""
    sys.path.insert(0, str(Path(__file__).parent))  # the sibling test module (importlib mode)
    from test_fallback_integrity import FIXTURE_PASS, LEGACY

    for name in ("KIBISIS_PASSPHRASE", "KIBISIS_PASSPHRASE_FILE", "KIBISIS_VERIFICATION_QUORUM", "KIBISIS_REQUIRE_FIPS"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(vault_module, "sqlcipher3", sqlite3)
    monkeypatch.setattr(vault_module, "_sqlcipher_available", lambda: False)
    monkeypatch.setenv("KIBISIS_ALLOW_PLAINTEXT", "1")
    counts = run_rounds(tmp_path / "race", "legacy")
    assert counts["rounds"] >= 3, counts
    assert counts["opens"] == counts["rounds"] * OPENERS, counts
    assert (counts["locked"], counts["integrity"], counts["duplicate"], counts["other"]) == (0, 0, 0, 0), counts
    for number in range(counts["rounds"]):
        vault = SQLiteMemoryVault(str(tmp_path / "race" / f"v-{number}.sqlite"), passphrase=FIXTURE_PASS, auto_gate=False)
        try:
            assert vault.verify_audit_chain()
            for (scope, category, key), content in LEGACY.items():
                assert vault.get(category, key, scope=scope).content == content
            assert vault._conn.execute("SELECT count(*) FROM vault_meta WHERE key = 'vault_id'").fetchone()[0] == 1
        finally:
            vault.close()
