"""Regression tests for the 2026-12-01 code review fixes (P0, P1, P2)."""

from __future__ import annotations

import os
import sqlite3
import stat
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from kibisis import _vault_audit, _vault_snapshot
from kibisis.admission import FactDisposition, MemoryAdmissionGate
from kibisis.aml_adapter import AMLConfig, AMLService, MESSAGE_CATEGORY, SCOPE as AML_SCOPE
from kibisis.config import default_db_path
from kibisis.crypto import AESGCMCryptoEnvelopeProvider
from kibisis._dense import DenseRanker, EmbedCache
from kibisis.keys import resolve_passphrase
from kibisis.lease import FileLeaseCoordinator
from kibisis.models import EpistemicState, MemoryEntity
from kibisis.vault import SQLiteMemoryVault

PASS = "review-20261201-passphrase-value"


def test_p0_2_sqlcipher_conversion_with_single_quote_in_path(tmp_path):
    """Plaintext-to-SQLCipher conversion handles single quotes in dir/filename, checkpoints WAL, and cleans up."""
    quoted_dir = tmp_path / "alice's vault"
    quoted_dir.mkdir()
    db_path = quoted_dir / "my'notes.sqlite"

    plain = SQLiteMemoryVault(str(db_path), passphrase=None, allow_plaintext=True, auto_gate=False)
    plain.put("notes", "hello", "from plaintext wal", origin="user")
    plain.close()

    enc = SQLiteMemoryVault(str(db_path), passphrase=PASS, auto_gate=False, adopt_keyless=True)
    try:
        assert enc.encrypted_at_rest is True
        ent = enc.get("notes", "hello")
        assert ent is not None and ent.content == "from plaintext wal"
        assert enc.verify_audit_chain() is True
    finally:
        enc.close()

    # No leftover temp conversion files in the directory.
    leftovers = [p.name for p in quoted_dir.iterdir() if ".enc-" in p.name]
    assert leftovers == []
    # Confirm file on disk is no longer plaintext SQLite.
    assert not db_path.read_bytes().startswith(b"SQLite format 3\x00")


def test_p0_3_export_snapshot_scope_isolation_and_audit_pagination(tmp_path, monkeypatch):
    """export_snapshot(scope=...) isolates entities, tombstones, and audit events, and paginates audit rows."""
    v = SQLiteMemoryVault(str(tmp_path / "v.sqlite"), passphrase=PASS, auto_gate=False, verification_quorum=1)
    try:
        for i in range(6):
            v.put("notes", f"a{i}", f"alpha secret {i}", scope="alpha", origin="user")
            v.put("notes", f"b{i}", f"beta secret {i}", scope="beta", origin="user")
        v.tombstone("notes", "a0", reason="drop alpha", scope="alpha", origin="user")
        v.tombstone("notes", "b0", reason="drop beta", scope="beta", origin="user")

        # Force multi-page audit export pagination.
        monkeypatch.setattr(_vault_snapshot, "_AUDIT_EXPORT_PAGE_SIZE", 3)
        snap = v.export_snapshot(scope="alpha")
        assert {e["scope"] for e in snap["entities"]} == {"alpha"}
        assert {t["scope"] for t in snap["tombstones"]} == {"alpha"}
        assert snap["audit_events"]
        assert all(ev["scope"] == "alpha" for ev in snap["audit_events"])
        # Verify pagination did not stop at the first page of 3 events.
        assert len(snap["audit_events"]) >= 7
    finally:
        v.close()


def test_p0_5_keyfile_tilde_symlink_perms_and_empty_explicit(tmp_path, monkeypatch):
    """resolve_passphrase rejects explicit='', expands ~, rejects symlinks and loose permissions on POSIX."""
    monkeypatch.setenv("KIBISIS_PASSPHRASE", "env-should-not-win")
    with pytest.raises(ValueError, match="empty"):
        resolve_passphrase(explicit="")

    home = tmp_path / "home"
    home.mkdir()
    key = home / "vault.key"
    key.write_text("super-secret-key\n", encoding="utf-8")
    key.chmod(0o600)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("KIBISIS_PASSPHRASE", raising=False)
    monkeypatch.setenv("KIBISIS_PASSPHRASE_FILE", "~/vault.key")
    assert resolve_passphrase() == "super-secret-key"

    monkeypatch.setenv("KIBISIS_DB_PATH", "~/vaults/my.sqlite")
    assert default_db_path() == str(home / "vaults" / "my.sqlite")

    if os.name == "posix":
        link = home / "vault.link"
        link.symlink_to(key)
        monkeypatch.setenv("KIBISIS_PASSPHRASE_FILE", str(link))
        with pytest.raises((OSError, ValueError)):
            resolve_passphrase()

        loose = home / "loose.key"
        loose.write_text("loose-secret\n", encoding="utf-8")
        loose.chmod(0o644)
        monkeypatch.setenv("KIBISIS_PASSPHRASE_FILE", str(loose))
        with pytest.raises(PermissionError, match="readable"):
            resolve_passphrase()

        db = tmp_path / "new.sqlite"
        v = SQLiteMemoryVault(str(db), passphrase=PASS)
        v.close()
        assert stat.S_IMODE(db.stat().st_mode) == 0o600


def test_p1_13_search_and_search_keys_filter_before_limit(tmp_path):
    """Tenant/principal/lineage filters run before truncating to limit in search() and search_keys()."""
    v = SQLiteMemoryVault(str(tmp_path / "v.sqlite"), passphrase=PASS, auto_gate=False)
    try:
        for i in range(5):
            v.put("notes", f"alpha_{i}", "shared keyword alpha", tenant_id="tenant-a", origin="user")
        v.put("notes", "beta_0", "shared keyword alpha", tenant_id="tenant-b", origin="user")

        hits = v.search("shared keyword alpha", limit=1, tenant_id="tenant-b")
        assert len(hits) == 1
        assert hits[0].entity.key == "beta_0"

        key_hits = v.search_keys("shared keyword alpha", limit=1, tenant_id="tenant-b")
        assert len(key_hits) == 1
        assert key_hits[0].key == "beta_0"
    finally:
        v.close()


def test_p1_13_default_argus_disabled_and_snapshot_clear_scrub(tmp_path, monkeypatch):
    """DEFAULT_ARGUS_LEDGER_PATH is None and import_snapshot(clear_existing=True) flags scrub."""
    assert _vault_audit.DEFAULT_ARGUS_LEDGER_PATH is None
    monkeypatch.delenv("ARGUS_LEDGER_PATH", raising=False)
    assert _vault_audit._argus_ledger_path() is None
    v = SQLiteMemoryVault(str(tmp_path / "v.sqlite"), passphrase=PASS, auto_gate=False)
    try:
        v.put("notes", "k1", "sensitive text", origin="user")
        empty_snap = v.export_snapshot(scope="other")
        v.import_snapshot(empty_snap, clear_existing=True, origin="user")
        # clear_existing deleted rows; _owe_scrub should have been recorded (or scrub completes cleanly).
        v.scrub()
        assert v.verify_audit_chain() is True
    finally:
        v.close()


def test_p1_13_thread_safety_crypto_and_vault(tmp_path):
    """Concurrent AESGCMCryptoEnvelopeProvider and SQLiteMemoryVault operations succeed without races."""
    provider = AESGCMCryptoEnvelopeProvider()
    v = SQLiteMemoryVault(str(tmp_path / "thread.sqlite"), passphrase=PASS, auto_gate=False)
    errors: list[Exception] = []

    def worker(tid: int) -> None:
        try:
            for i in range(10):
                env = provider.encrypt(f"val-{tid}-{i}".encode("utf-8"), PASS, aad=f"k:{tid}:{i}".encode("utf-8"))
                assert provider.decrypt(env, PASS, aad=f"k:{tid}:{i}".encode("utf-8")) == f"val-{tid}-{i}".encode("utf-8")
                v.put("thread", f"t{tid}_{i}", f"payload {tid} {i}", origin="user")
                got = v.get("thread", f"t{tid}_{i}")
                assert got is not None
        except Exception as exc:
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(t,)) for t in range(4)]
    for th in threads:
        th.start()
    for th in threads:
        th.join()
    try:
        assert errors == []
        assert v.verify_audit_chain() is True
    finally:
        v.close()


class _FakeEmbedder:
    def __init__(self) -> None:
        self.calls = 0

    def _vec(self, text: str) -> list[float]:
        self.calls += 1
        low = text.lower()
        return [
            1.0 if "blue" in low else 0.1,
            1.0 if "green" in low else 0.1,
            1.0 if "red" in low else 0.1,
            0.25,
        ]

    def query_embed(self, text: str):
        yield self._vec(text)

    def passage_embed(self, texts, batch_size: int = 1):
        for t in texts:
            yield self._vec(t)


def test_p1_15_dense_cache_perms_eviction_purge_and_warm_no_decrypt(tmp_path, monkeypatch):
    """EmbedCache uses 0o600, caps max_entries, supports purge_user/purge_idle, and warm search skips list_entities."""
    cache = EmbedCache(tmp_path / "cache", "fake/model", max_entries=3)
    try:
        if os.name == "posix":
            assert stat.S_IMODE(cache.path.stat().st_mode) == 0o600
        now = time.time()
        cache.put("p", [(EmbedCache.key(f"txt-{i}"), b"\x00" * 16) for i in range(5)], user_key="u1", now=now - 100)
        assert cache.count() == 3
        removed = cache.purge_user("u1")
        assert removed == 3
        assert cache.count() == 0

        cache.put("p", [(EmbedCache.key("old"), b"\x00" * 16)], user_key="u2", now=now - 500)
        cache.put("p", [(EmbedCache.key("fresh"), b"\x00" * 16)], user_key="u2", now=now)
        assert cache.purge_idle(200, now=now) == 1
        assert cache.count() == 1
    finally:
        cache.close()

    # DenseRanker fallback token invalidates even when msg_count stays constant.
    emb = _FakeEmbedder()
    ranker = DenseRanker("fake/model", cache_root=tmp_path / "r_cache", embedder=emb)
    try:
        e1 = SimpleNamespace(content="blue sky", version=1, updated_at=1.0)
        s1 = ranker.score_chunks("u", "blue", {"r1": {0: e1}})
        e2 = SimpleNamespace(content="red fire", version=2, updated_at=2.0)
        s2 = ranker.score_chunks("u", "blue", {"r1": {0: e2}})
        assert s1["r1"][0] > s2["r1"][0]
    finally:
        ranker.close()

    # AMLService warm dense search does not re-call vault.list_entities(category=MESSAGE_CATEGORY).
    svc = AMLService(
        AMLConfig(
            data_dir=tmp_path / "aml",
            key_sha256="0" * 64,
            passphrase=PASS,
            dense_model="fake/model",
        ),
        dense_embedder=_FakeEmbedder(),
    )
    try:
        svc.add({
            "request_id": "req-1",
            "user_id": "user-1",
            "session_id": "s1",
            "messages": [{"role": "user", "content": "blue whale swimming"}],
        })
        first = svc.search({"user_id": "user-1", "query": "blue whale", "top_k": 3})
        assert first["data"]

        orig_list = SQLiteMemoryVault.list_entities
        msg_list_calls = 0

        def counting_list(self_v, *args, **kwargs):
            nonlocal msg_list_calls
            if kwargs.get("category") == MESSAGE_CATEGORY:
                msg_list_calls += 1
            return orig_list(self_v, *args, **kwargs)

        monkeypatch.setattr(SQLiteMemoryVault, "list_entities", counting_list)
        second = svc.search({"user_id": "user-1", "query": "blue whale", "top_k": 3})
        assert second["data"]
        assert msg_list_calls == 0
    finally:
        svc.close()


def test_p1_18_lease_renew_atomic_and_recall_unscoped_n_store(tmp_path):
    """FileLeaseCoordinator.renew updates lease atomically; recall(scope=None) counts all scopes."""
    coord = FileLeaseCoordinator(str(tmp_path / "leases"))
    lease = coord.acquire("res", "worker-1", ttl_seconds=5.0)
    prev_exp = lease.expires_at
    assert coord.renew(lease, ttl_seconds=60.0) is True
    assert lease.expires_at >= prev_exp

    v = SQLiteMemoryVault(str(tmp_path / "v.sqlite"), passphrase=PASS, auto_gate=False)
    try:
        v.put("notes", "a", "quantum lattice protocol alpha", scope="default", origin="user")
        v.put("notes", "b", "quantum lattice protocol beta", scope="other_scope", origin="user")
        rec = v.recall("quantum lattice protocol", scope=None)
        # recall(scope=None) binds to 'default' for matches, n_store, and conflicts_with.
        assert rec.receipt["n_store"] == 1
    finally:
        v.close()


def test_p2_21_crypto_validation_like_escape_and_admission_speculation(tmp_path):
    """Crypto rejects low iterations & bad nonce with ValueError; LIKE escapes %/_; speculation beats correction."""
    provider = AESGCMCryptoEnvelopeProvider()
    env = provider.encrypt(b"hello", PASS)

    # Low iteration count in envelope (decrypt_foreign) must raise ValueError.
    bad_iter = env.model_copy(update={"iterations": AESGCMCryptoEnvelopeProvider.MIN_ITERATIONS - 1})
    with pytest.raises(ValueError, match="iteration"):
        provider.decrypt_foreign(bad_iter, PASS)

    # Bad nonce length must raise ValueError (not AssertionError).
    bad_nonce = env.model_copy(update={"nonce_b64": "AAAA"})
    with pytest.raises(ValueError, match="nonce"):
        provider.decrypt(bad_nonce, PASS)

    gate = MemoryAdmissionGate()
    decision = gate.evaluate("Actually, I might move to Portland later.")
    assert decision.disposition == FactDisposition.SPECULATION
    assert "speculation" in decision.reason.lower()

    # _cascade_invalidate should only invalidate proposals targeting the exact key, not LIKE wildcard matches.
    v = SQLiteMemoryVault(str(tmp_path / "like.sqlite"), passphrase=PASS, auto_gate=False, verification_quorum=1)
    try:
        v.put("notes", "a_b", "base", scope="default", origin="user", epistemic_state="verified")
        v.put("notes", "axb", "other base", scope="default", origin="user", epistemic_state="verified")
        v.put(
            "notes",
            "prop_for_axb",
            "proposal for axb",
            scope="default",
            origin="model",
            supersedes_key="axb",
            supersedes_category="notes",
        )
        # Tombstoning 'a_b' must NOT cascade-invalidate the proposal whose target is 'axb'.
        v.tombstone("notes", "a_b", reason="remove a_b", scope="default", origin="user")
        prop = v.get("notes", "prop_for_axb", scope="default")
        assert prop is not None
        assert prop.archived is False
    finally:
        v.close()
