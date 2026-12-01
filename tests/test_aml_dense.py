"""Tests for the opt-in local dense retrieval leg and hybrid fusion in the AML adapter."""

from __future__ import annotations

import hashlib
import importlib.util
from pathlib import Path
from typing import Dict, Iterable, List, Sequence

import pytest

from kibisis.__main__ import main as cli_main
from kibisis._dense import DenseRanker, EmbedCache, fuse_chunks, pieces
from kibisis.aml_adapter import AMLConfig, AMLService

KEY_SHA = hashlib.sha256(b"test-aml-key").hexdigest()


class _SemanticStubEmbedder:
    """Deterministic bag-of-concepts embedder for unit tests with zero external packages."""

    CONCEPTS: Dict[str, List[float]] = {
        "canine": [1.0, 0.0, 0.0, 0.0],
        "dog": [1.0, 0.0, 0.0, 0.0],
        "puppy": [0.95, 0.05, 0.0, 0.0],
        "automobile": [0.0, 1.0, 0.0, 0.0],
        "car": [0.0, 1.0, 0.0, 0.0],
        "vehicle": [0.0, 0.9, 0.1, 0.0],
        "astronomy": [0.0, 0.0, 1.0, 0.0],
        "telescope": [0.0, 0.0, 0.95, 0.05],
        "cooking": [0.0, 0.0, 0.0, 1.0],
        "pasta": [0.0, 0.0, 0.0, 0.95],
    }

    def __init__(self) -> None:
        self.passage_calls: List[List[str]] = []
        self.query_calls: List[str] = []

    def _vec(self, text: str) -> List[float]:
        vec = [0.0, 0.0, 0.0, 0.0]
        for raw in text.lower().replace("?", " ").replace(".", " ").replace(",", " ").split():
            if raw in self.CONCEPTS:
                c = self.CONCEPTS[raw]
                vec = [a + b for a, b in zip(vec, c)]
        return vec

    def passage_embed(self, texts: Sequence[str], batch_size: int = 1) -> Iterable[List[float]]:
        self.passage_calls.append(list(texts))
        return [self._vec(t) for t in texts]

    def query_embed(self, text: str) -> Iterable[List[float]]:
        self.query_calls.append(text)
        return [self._vec(text)]


def _cfg(tmp_path: Path, **overrides) -> AMLConfig:
    params = dict(
        data_dir=str(tmp_path / "vaults"),
        key_sha256=KEY_SHA,
        passphrase=None,
    )
    params.update(overrides)
    return AMLConfig(**params)


def test_config_validation_rejects_bad_dense_args(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="dense_model"):
        _cfg(tmp_path, dense_model="   ")
    with pytest.raises(ValueError, match="dense_fusion"):
        _cfg(tmp_path, dense_model="stub/v1", dense_fusion="linear")
    for bad_w in (0.0, -1.0, float("nan"), float("inf"), True):
        with pytest.raises(ValueError, match="dense_weight"):
            _cfg(tmp_path, dense_model="stub/v1", dense_weight=bad_w)


def test_pieces_splits_long_text_into_windows() -> None:
    assert pieces("   ") == []
    assert pieces("short text") == ["short text"]
    words = [f"w{i}" for i in range(450)]
    out = pieces(" ".join(words), piece_words=200)
    assert [len(p.split()) for p in out] == [200, 200, 50]


def test_embed_cache_roundtrip_and_model_mismatch(tmp_path: Path) -> None:
    cache = EmbedCache(tmp_path / "cache", "stub/v1")
    k = EmbedCache.key("hello world")
    cache.put("p", [(k, b"\x00\x00\x80?" * 4)])
    got = cache.get("p", [k])
    assert got[k] == b"\x00\x00\x80?" * 4
    cache.close()

    reopened = EmbedCache(tmp_path / "cache", "stub/v1")
    assert reopened.get("p", [k])[k] == b"\x00\x00\x80?" * 4
    reopened.close()

    # Manually corrupt stored model name to ensure mismatch is refused
    import sqlite3

    db = sqlite3.connect(reopened.path)
    db.execute("UPDATE meta SET value = 'other/v2' WHERE name = 'model'")
    db.commit()
    db.close()
    with pytest.raises(ValueError, match="holds embeddings"):
        EmbedCache(tmp_path / "cache", "stub/v1")


def test_fuse_chunks_rrf_and_weighted_with_tie_order() -> None:
    order = {"r1": (1.0, "r1"), "r2": (2.0, "r2"), "r3": (3.0, "r3")}
    rrf = fuse_chunks({"r1": 10.0}, {"r2": 0.9, "r1": 0.4}, order, fusion="rrf", weight=1.0)
    # r1 is in both BM25 (#1) and dense (#2), so it beats dense-only r2 (#1)
    assert [r for r, _ in rrf] == ["r1", "r2"]

    weighted = fuse_chunks({"r1": 10.0}, {"r2": 0.9}, order, fusion="weighted", weight=2.0)
    # r2 dense-only gets 2.0 vs r1 BM25-only 1.0
    assert [r for r, _ in weighted] == ["r2", "r1"]

    # Exact tie breaks deterministically by chronological order
    tied = fuse_chunks({"r2": 5.0, "r1": 5.0}, {}, order, fusion="rrf")
    assert [r for r, _ in tied] == ["r1", "r2"]


def test_dense_surfaces_zero_lexical_overlap_match_and_context_before(tmp_path: Path) -> None:
    stub = _SemanticStubEmbedder()
    cfg_lex = _cfg(tmp_path / "lex")
    cfg_hyb = _cfg(tmp_path / "hyb", dense_model="stub/v1", dense_fusion="rrf")
    svc_lex = AMLService(cfg_lex)
    svc_hyb = AMLService(cfg_hyb, dense_embedder=stub)
    try:
        req_dog = {
            "request_id": "req-dog",
            "user_id": "u1",
            "session_id": "s1",
            "messages": [
                {"role": "user", "content": "Before I forget, here is a quick note.", "timestamp": 1700000000000},
                {"role": "user", "content": "My puppy loves chasing tennis balls.", "timestamp": 1700000001000},
            ],
        }
        req_car = {
            "request_id": "req-car",
            "user_id": "u1",
            "session_id": "s2",
            "messages": [
                {"role": "user", "content": "We bought a red automobile last week.", "timestamp": 1700000002000},
            ],
        }
        for svc in (svc_lex, svc_hyb):
            svc.add(req_dog)
            svc.add(req_car)

        # Lexical BM25 alone misses "canine" (zero word overlap with "puppy")
        assert svc_lex.search({"user_id": "u1", "query": "canine"})["data"] == []

        # Hybrid dense+BM25 surfaces the puppy chunk AND includes context_before message 0
        res = svc_hyb.search({"user_id": "u1", "query": "canine"})
        assert len(res["data"]) == 1
        content = res["data"][0]["content"]
        assert "My puppy loves chasing tennis balls." in content
        assert "Before I forget, here is a quick note." in content
    finally:
        svc_lex.close()
        svc_hyb.close()


def test_dense_caches_passages_and_invalidates_on_add(tmp_path: Path) -> None:
    stub = _SemanticStubEmbedder()
    svc = AMLService(_cfg(tmp_path, dense_model="stub/v1", dense_fusion="weighted", dense_weight=1.5), dense_embedder=stub)
    try:
        svc.add({
            "request_id": "r1",
            "user_id": "u1",
            "session_id": "s1",
            "messages": [{"role": "user", "content": "My dog sleeps on the rug.", "timestamp": 1700000000000}],
        })
        r1 = svc.search({"user_id": "u1", "query": "canine"})
        assert len(r1["data"]) == 1
        first_passage_calls = len(stub.passage_calls)
        assert first_passage_calls == 1

        # Second search without new add() reuses both in-memory user matrix and SQLite cache
        svc.search({"user_id": "u1", "query": "dog"})
        assert len(stub.passage_calls) == first_passage_calls

        # New add() invalidates user matrix so new chunk is immediately found
        svc.add({
            "request_id": "r2",
            "user_id": "u1",
            "session_id": "s2",
            "messages": [{"role": "user", "content": "I got a telescope for stargazing.", "timestamp": 1700000005000}],
        })
        r2 = svc.search({"user_id": "u1", "query": "astronomy"})
        assert len(r2["data"]) == 1
        assert "telescope" in r2["data"][0]["content"]
    finally:
        svc.close()


def test_dense_composes_with_word_forms_resolve_dates_and_fill_tokens(tmp_path: Path) -> None:
    stub = _SemanticStubEmbedder()
    svc = AMLService(
        _cfg(
            tmp_path,
            dense_model="stub/v1",
            dense_fusion="rrf",
            word_forms=True,
            resolve_dates=True,
            fill_tokens=2000,
        ),
        dense_embedder=stub,
    )
    try:
        svc.add({
            "request_id": "r1",
            "user_id": "u1",
            "session_id": "s1",
            "messages": [
                {"role": "user", "content": "Yesterday my dog went to the park.", "timestamp": 1700000000000},
                {"role": "assistant", "content": "Sounds fun!", "timestamp": 1700000001000},
            ],
        })
        svc.add({
            "request_id": "r2",
            "user_id": "u1",
            "session_id": "s2",
            "messages": [
                {"role": "user", "content": "I cooked pasta for dinner.", "timestamp": 1700000010000},
            ],
        })
        res = svc.search({"user_id": "u1", "query": "canine"})
        items = res["data"]
        # Pass-1 dense match is r1 (with relative date resolved + expanded full chunk), Pass-3 backfills r2
        assert len(items) == 2
        assert "Yesterday [13 November 2023]" in items[0]["content"]
        assert "Sounds fun!" in items[0]["content"]
        assert "pasta" in items[1]["content"]
        # Scores stay strictly non-increasing
        assert items[0]["score"] >= items[1]["score"] > 0
    finally:
        svc.close()


def test_dense_fails_fast_without_fastembed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    orig_find_spec = importlib.util.find_spec

    def _no_fastembed(name: str, *args, **kwargs):
        if name == "fastembed":
            return None
        return orig_find_spec(name, *args, **kwargs)

    monkeypatch.setattr(importlib.util, "find_spec", _no_fastembed)
    with pytest.raises(ValueError, match="kibisis\\[dense\\]"):
        DenseRanker("BAAI/bge-small-en-v1.5", cache_root=tmp_path / "cache")

    rc = cli_main([
        "aml-serve",
        "--plaintext",
        "--key-sha256", KEY_SHA,
        "--data-dir", str(tmp_path / "vaults"),
        "--dense", "BAAI/bge-small-en-v1.5",
        "--dense-fusion", "rrf",
        "--dense-weight", "1.0",
    ])
    assert rc == 2
