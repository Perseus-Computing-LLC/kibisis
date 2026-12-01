"""Optional local ONNX dense retrieval leg and hybrid fusion for Kibisis adapters.

Nothing here runs unless a dense model is explicitly configured. ``fastembed`` and ``numpy`` are
imported lazily so the default lexical install stays dependency-free and offline. When ``numpy`` is
present, cosine similarity runs via vectorized matrix multiplication; otherwise a pure-Python
fallback handles injected test embedders without requiring extra packages in CI.
"""

from __future__ import annotations

import hashlib
import importlib.util
import math
import sqlite3
import struct
import threading
from collections import OrderedDict
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

PIECE_WORDS = 200
RRF_K = 60
ONNX_THREADS = 8
DENSE_FUSIONS = ("rrf", "weighted")


def pieces(text: str, *, piece_words: int = PIECE_WORDS) -> List[str]:
    """Split a message into consecutive whitespace-delimited windows of at most ``piece_words``."""
    stripped = (text or "").strip()
    if not stripped:
        return []
    words = stripped.split()
    if len(words) <= piece_words:
        return [stripped]
    return [" ".join(words[i:i + piece_words]) for i in range(0, len(words), piece_words)]


def load_embedder(model: str, *, threads: int = ONNX_THREADS) -> Any:
    """Load a local ``fastembed.TextEmbedding`` model, preferring already-cached local files."""
    try:
        from fastembed import TextEmbedding
    except ImportError as exc:
        raise ValueError(
            "--dense needs fastembed: install the 'dense' extra (pip install 'kibisis[dense]')"
        ) from exc
    try:
        return TextEmbedding(model, threads=threads, local_files_only=True)
    except ValueError:
        return TextEmbedding(model, threads=threads)


def _pack_f32(vec: Sequence[float]) -> bytes:
    return struct.pack(f"<{len(vec)}f", *(float(x) for x in vec))


def _unpack_f32(blob: bytes) -> Tuple[float, ...]:
    n = len(blob) // 4
    return struct.unpack(f"<{n}f", blob)


def _unit_vec(vec: Sequence[float]) -> Tuple[float, ...]:
    norm = math.sqrt(sum(float(x) * float(x) for x in vec))
    if norm <= 0.0:
        return tuple(0.0 for _ in vec)
    return tuple(float(x) / norm for x in vec)


class EmbedCache:
    """Content-addressed SQLite float32 vector cache: ``(kind, sha256) -> vector``."""

    def __init__(self, root: Path, model: str) -> None:
        root = Path(root)
        root.mkdir(parents=True, exist_ok=True)
        safe = "".join(c if c.isalnum() or c in "-._" else "_" for c in model)
        digest = hashlib.sha256(model.encode("utf-8")).hexdigest()[:12]
        self.path = root / f"{safe}-{digest}.sqlite"
        self._lock = threading.Lock()
        self._db = sqlite3.connect(self.path, timeout=120, check_same_thread=False)
        self._db.execute("PRAGMA page_size = 16384")
        with self._lock, self._db:
            self._db.execute("CREATE TABLE IF NOT EXISTS meta (name TEXT PRIMARY KEY, value TEXT NOT NULL)")
            self._db.execute(
                "CREATE TABLE IF NOT EXISTS vectors ("
                "kind TEXT NOT NULL, sha256 BLOB NOT NULL, vector BLOB NOT NULL, PRIMARY KEY (kind, sha256))"
            )
            row = self._db.execute("SELECT value FROM meta WHERE name = 'model'").fetchone()
            if row is None:
                self._db.execute("INSERT INTO meta VALUES ('model', ?)", (model,))
            elif row[0] != model:
                raise ValueError(f"{self.path} holds embeddings of {row[0]!r}, not {model!r}")

    @staticmethod
    def key(text: str) -> bytes:
        return hashlib.sha256(text.encode("utf-8")).digest()

    def get(self, kind: str, keys: Sequence[bytes]) -> Dict[bytes, bytes]:
        out: Dict[bytes, bytes] = {}
        with self._lock:
            for i in range(0, len(keys), 500):
                part = keys[i:i + 500]
                marks = ",".join("?" * len(part))
                for k, blob in self._db.execute(
                    f"SELECT sha256, vector FROM vectors WHERE kind = ? AND sha256 IN ({marks})",
                    (kind, *part),
                ):
                    out[bytes(k)] = bytes(blob)
        return out

    def put(self, kind: str, rows: Sequence[Tuple[bytes, bytes]]) -> None:
        if not rows:
            return
        with self._lock, self._db:
            self._db.executemany(
                "INSERT OR REPLACE INTO vectors VALUES (?, ?, ?)",
                [(kind, k, blob) for k, blob in rows],
            )

    def close(self) -> None:
        with self._lock:
            self._db.close()


def fuse_chunks(
    bm25_scores: Mapping[str, float],
    dense_scores: Mapping[str, float],
    order: Mapping[str, Any],
    *,
    fusion: str = "rrf",
    weight: float = 1.0,
    rrf_k: int = RRF_K,
) -> List[Tuple[str, float]]:
    """Combine lexical BM25 and dense cosine scores into a descending ``[(rid, score), ...]`` list.

    Ties break deterministically by ``order[rid]`` (chronological ingestion order).
    """
    rids = list(dict.fromkeys([*bm25_scores.keys(), *dense_scores.keys()]))
    if not rids:
        return []
    if fusion == "rrf":
        by_bm25 = sorted(
            (r for r in rids if bm25_scores.get(r, 0.0) > 0.0),
            key=lambda r: (-bm25_scores[r], order.get(r, (0.0, r))),
        )
        by_dense = sorted(
            (r for r in rids if dense_scores.get(r, 0.0) > 0.0),
            key=lambda r: (-dense_scores[r], order.get(r, (0.0, r))),
        )
        fused: Dict[str, float] = {r: 0.0 for r in rids}
        for rank, r in enumerate(by_bm25, 1):
            fused[r] += 1.0 / (rrf_k + rank)
        for rank, r in enumerate(by_dense, 1):
            fused[r] += weight / (rrf_k + rank)
    elif fusion == "weighted":
        bm25_top = max((s for s in bm25_scores.values() if s > 0.0), default=0.0)
        dense_top = max((s for s in dense_scores.values() if s > 0.0), default=0.0)
        fused = {}
        for r in rids:
            b = max(0.0, bm25_scores.get(r, 0.0))
            d = max(0.0, dense_scores.get(r, 0.0))
            b_norm = (b / bm25_top) if bm25_top > 0.0 else 0.0
            d_norm = (d / dense_top) if dense_top > 0.0 else 0.0
            fused[r] = b_norm + weight * d_norm
    else:
        raise ValueError(f"dense_fusion must be one of {', '.join(DENSE_FUSIONS)}")
    ranked = sorted(
        ((r, s) for r, s in fused.items() if s > 0.0),
        key=lambda item: (-item[1], order.get(item[0], (0.0, item[0]))),
    )
    return ranked


class DenseRanker:
    """Thread-safe local dense scorer with per-user cached piece matrices and optional SQLite cache."""

    def __init__(
        self,
        model: str,
        *,
        cache_root: Optional[Path] = None,
        embedder: Any = None,
        max_users: int = 64,
        threads: int = ONNX_THREADS,
    ) -> None:
        self.model = model
        if embedder is None and importlib.util.find_spec("fastembed") is None:
            raise ValueError(
                "--dense needs fastembed: install the 'dense' extra (pip install 'kibisis[dense]')"
            )
        self._embedder = embedder
        self._threads = threads
        self._max_users = max(1, max_users)
        self._cache = EmbedCache(cache_root, model) if cache_root is not None else None
        self._lock = threading.Lock()
        self._model_lock = threading.Lock()
        # user_id -> (fingerprint, owners: list[tuple[rid, msg_idx]], matrix_or_rows)
        self._users: OrderedDict[str, Tuple[int, List[Tuple[str, int]], Any]] = OrderedDict()

    def _get_embedder(self) -> Any:
        if self._embedder is None:
            with self._model_lock:
                if self._embedder is None:
                    self._embedder = load_embedder(self.model, threads=self._threads)
        return self._embedder

    def _embed_blobs(self, kind: str, texts: Sequence[str]) -> Dict[bytes, bytes]:
        keys = list(dict.fromkeys(EmbedCache.key(t) for t in texts))
        found = self._cache.get(kind, keys) if self._cache is not None else {}
        missing: Dict[bytes, str] = {}
        for t in texts:
            k = EmbedCache.key(t)
            if k not in found and k not in missing:
                missing[k] = t
        if missing:
            embedder = self._get_embedder()
            missing_keys = list(missing.keys())
            missing_texts = [missing[k] for k in missing_keys]
            if kind == "q":
                made: Iterable[Any] = (next(iter(embedder.query_embed(t))) for t in missing_texts)
            else:
                made = embedder.passage_embed(missing_texts, batch_size=1)
            fresh: List[Tuple[bytes, bytes]] = []
            for k, vec in zip(missing_keys, made, strict=True):
                blob = _pack_f32(vec)
                fresh.append((k, blob))
                found[k] = blob
            if self._cache is not None:
                self._cache.put(kind, fresh)
        return found

    def invalidate(self, user_id: str) -> None:
        """Drop any cached in-memory piece matrix for ``user_id`` (call after ``add``)."""
        with self._lock:
            self._users.pop(user_id, None)

    def close(self) -> None:
        with self._lock:
            self._users.clear()
        if self._cache is not None:
            self._cache.close()

    def _build_user_index(
        self,
        user_id: str,
        by_rid: Mapping[str, Mapping[int, Any]],
    ) -> Tuple[List[Tuple[str, int]], Any]:
        msg_count = sum(len(lines) for lines in by_rid.values())
        with self._lock:
            cached = self._users.get(user_id)
            if cached is not None and cached[0] == msg_count:
                self._users.move_to_end(user_id)
                return cached[1], cached[2]

        owners: List[Tuple[str, int]] = []
        piece_texts: List[str] = []
        for rid, lines in by_rid.items():
            for n in sorted(lines):
                entity = lines[n]
                content = entity.content if hasattr(entity, "content") else str(entity)
                for p in pieces(content):
                    owners.append((rid, n))
                    piece_texts.append(p)
        if not owners:
            return [], None

        blobs = self._embed_blobs("p", piece_texts)
        raw_vecs = [blobs[EmbedCache.key(p)] for p in piece_texts]
        try:
            import numpy as np

            mat = np.stack([np.frombuffer(b, dtype=np.float32) for b in raw_vecs]).astype(np.float64)
            norms = np.linalg.norm(mat, axis=1, keepdims=True)
            matrix: Any = mat / np.where(norms > 0.0, norms, 1.0)
        except ImportError:
            matrix = [_unit_vec(_unpack_f32(b)) for b in raw_vecs]

        with self._lock:
            self._users[user_id] = (msg_count, owners, matrix)
            self._users.move_to_end(user_id)
            while len(self._users) > self._max_users:
                self._users.popitem(last=False)
        return owners, matrix

    def score_chunks(
        self,
        user_id: str,
        query: str,
        by_rid: Mapping[str, Mapping[int, Any]],
    ) -> Dict[str, Tuple[float, int]]:
        """Return ``rid -> (max_cosine_floored_at_0, best_msg_idx)`` for ``query``."""
        owners, matrix = self._build_user_index(user_id, by_rid)
        if not owners or matrix is None:
            return {}
        q_blob = self._embed_blobs("q", [query])[EmbedCache.key(query)]
        try:
            import numpy as np

            if isinstance(matrix, np.ndarray):
                q = np.frombuffer(q_blob, dtype=np.float32).astype(np.float64)
                qn = float(np.linalg.norm(q))
                if qn <= 0.0:
                    return {}
                sims = (matrix @ (q / qn)).tolist()
            else:
                q_u = _unit_vec(_unpack_f32(q_blob))
                sims = [sum(a * b for a, b in zip(row, q_u)) for row in matrix]
        except ImportError:
            q_u = _unit_vec(_unpack_f32(q_blob))
            sims = [sum(a * b for a, b in zip(row, q_u)) for row in matrix]

        best: Dict[str, Tuple[float, int]] = {}
        for (rid, msg_idx), sim in zip(owners, sims, strict=True):
            s = max(0.0, float(sim))
            prev = best.get(rid)
            if prev is None or s > prev[0]:
                best[rid] = (s, msg_idx)
        return best
