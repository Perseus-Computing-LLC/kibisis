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
import os
import sqlite3
import struct
import threading
import time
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

    def __init__(self, root: Path, model: str, *, max_entries: Optional[int] = None) -> None:
        if max_entries is not None and max_entries < 1:
            raise ValueError("max_entries must be >= 1")
        root = Path(root)
        root.mkdir(parents=True, exist_ok=True)
        if os.name == "posix":
            try:
                os.chmod(root, 0o700)
            except OSError:
                pass
        safe = "".join(c if c.isalnum() or c in "-._" else "_" for c in model)
        digest = hashlib.sha256(model.encode("utf-8")).hexdigest()[:12]
        self.path = root / f"{safe}-{digest}.sqlite"
        self.max_entries = max_entries
        self._lock = threading.Lock()
        if not self.path.exists():
            try:
                fd = os.open(str(self.path), os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)
                os.close(fd)
            except FileExistsError:
                pass
            except OSError:
                pass
        elif os.name == "posix":
            try:
                os.chmod(self.path, 0o600)
            except OSError:
                pass
        self._db = sqlite3.connect(self.path, timeout=120, check_same_thread=False)
        self._db.execute("PRAGMA page_size = 16384")
        with self._lock, self._db:
            self._db.execute("CREATE TABLE IF NOT EXISTS meta (name TEXT PRIMARY KEY, value TEXT NOT NULL)")
            self._db.execute(
                "CREATE TABLE IF NOT EXISTS vectors ("
                "kind TEXT NOT NULL, sha256 BLOB NOT NULL, vector BLOB NOT NULL, "
                "used_at REAL NOT NULL DEFAULT 0, PRIMARY KEY (kind, sha256))"
            )
            cols = {r[1] for r in self._db.execute("PRAGMA table_info(vectors)").fetchall()}
            if "used_at" not in cols:
                self._db.execute("ALTER TABLE vectors ADD COLUMN used_at REAL NOT NULL DEFAULT 0")
            self._db.execute(
                "CREATE TABLE IF NOT EXISTS user_vectors ("
                "user_key TEXT NOT NULL, kind TEXT NOT NULL, sha256 BLOB NOT NULL, "
                "PRIMARY KEY (user_key, kind, sha256))"
            )
            self._db.execute(
                "CREATE INDEX IF NOT EXISTS idx_user_vectors_vec ON user_vectors (kind, sha256)"
            )
            row = self._db.execute("SELECT value FROM meta WHERE name = 'model'").fetchone()
            if row is None:
                self._db.execute("INSERT INTO meta VALUES ('model', ?)", (model,))
            elif row[0] != model:
                raise ValueError(f"{self.path} holds embeddings of {row[0]!r}, not {model!r}")

    @staticmethod
    def key(text: str) -> bytes:
        return hashlib.sha256(text.encode("utf-8")).digest()

    @staticmethod
    def user_key(user_id: str) -> str:
        return hashlib.sha256(user_id.encode("utf-8")).hexdigest()[:32]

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

    def put(
        self,
        kind: str,
        rows: Sequence[Tuple[bytes, bytes]],
        *,
        user_key: Optional[str] = None,
        now: Optional[float] = None,
    ) -> None:
        if not rows:
            return
        ts = time.time() if now is None else float(now)
        with self._lock, self._db:
            self._db.executemany(
                "INSERT OR REPLACE INTO vectors (kind, sha256, vector, used_at) VALUES (?, ?, ?, ?)",
                [(kind, k, blob, ts) for k, blob in rows],
            )
            if user_key is not None:
                self._db.executemany(
                    "INSERT OR IGNORE INTO user_vectors (user_key, kind, sha256) VALUES (?, ?, ?)",
                    [(user_key, kind, k) for k, _ in rows],
                )
            if self.max_entries is not None:
                total = int(self._db.execute("SELECT COUNT(*) FROM vectors").fetchone()[0])
                excess = total - self.max_entries
                if excess > 0:
                    victims = self._db.execute(
                        "SELECT kind, sha256 FROM vectors ORDER BY used_at ASC, rowid ASC LIMIT ?",
                        (excess,),
                    ).fetchall()
                    self._db.executemany(
                        "DELETE FROM vectors WHERE kind = ? AND sha256 = ?",
                        victims,
                    )
                    self._db.executemany(
                        "DELETE FROM user_vectors WHERE kind = ? AND sha256 = ?",
                        victims,
                    )

    def link_user(self, user_key: str, kind: str, keys: Sequence[bytes]) -> None:
        if not keys:
            return
        with self._lock, self._db:
            self._db.executemany(
                "INSERT OR IGNORE INTO user_vectors (user_key, kind, sha256) VALUES (?, ?, ?)",
                [(user_key, kind, k) for k in keys],
            )

    def purge_user(self, user_key: str) -> int:
        """Delete vector associations for ``user_key`` and remove vectors no longer referenced by any user."""
        with self._lock, self._db:
            owned = self._db.execute(
                "SELECT kind, sha256 FROM user_vectors WHERE user_key = ?",
                (user_key,),
            ).fetchall()
            if not owned:
                return 0
            self._db.execute("DELETE FROM user_vectors WHERE user_key = ?", (user_key,))
            removed = 0
            for kind, sha in owned:
                still = self._db.execute(
                    "SELECT 1 FROM user_vectors WHERE kind = ? AND sha256 = ? LIMIT 1",
                    (kind, sha),
                ).fetchone()
                if still is None:
                    cur = self._db.execute(
                        "DELETE FROM vectors WHERE kind = ? AND sha256 = ?",
                        (kind, sha),
                    )
                    removed += cur.rowcount
            return removed

    def purge_idle(self, max_idle_s: float, *, now: Optional[float] = None) -> int:
        """Delete cached vectors whose ``used_at`` is older than ``now - max_idle_s``."""
        cutoff = (time.time() if now is None else float(now)) - float(max_idle_s)
        with self._lock, self._db:
            victims = self._db.execute(
                "SELECT kind, sha256 FROM vectors WHERE used_at > 0 AND used_at < ?",
                (cutoff,),
            ).fetchall()
            if not victims:
                return 0
            self._db.executemany("DELETE FROM vectors WHERE kind = ? AND sha256 = ?", victims)
            self._db.executemany("DELETE FROM user_vectors WHERE kind = ? AND sha256 = ?", victims)
            return len(victims)

    def count(self) -> int:
        with self._lock:
            return int(self._db.execute("SELECT COUNT(*) FROM vectors").fetchone()[0])

    def close(self) -> None:
        with self._lock:
            self._db.close()


def purge_texts_in_cache_file(
    path: Any, texts: Iterable[str], *, piece_words: int = PIECE_WORDS
) -> Dict[str, int]:
    """Remove the cached vectors of ``texts`` from one cache file, under every kind and every user.

    The cache is keyed by the SHA-256 of the exact string that was embedded, so a text is looked up
    as given, stripped, and as each of its ``piece_words`` windows (the strings an adapter embeds).
    A vector embedded from a different rendering of the same content is not found this way: delete
    the cache file instead, it is rebuilt on demand. Deleted cells are zeroed and the file is
    vacuumed. Piece matrices a running process holds in memory are not touched; restart it.

    Returns ``vectors_removed``, ``links_removed`` (per-user references) and ``remaining`` (rows
    still stored under any of the looked-up keys, 0 when the purge held).
    """
    path = str(path)
    if not os.path.isfile(path):
        raise FileNotFoundError(path)
    keys = set()
    for text in texts:
        if not text:
            continue
        for candidate in (text, text.strip(), *pieces(text, piece_words=piece_words)):
            if candidate:
                keys.add(EmbedCache.key(candidate))
    out = {"vectors_removed": 0, "links_removed": 0, "remaining": 0}
    conn = sqlite3.connect(path, timeout=120)
    try:
        try:
            conn.execute("PRAGMA secure_delete = ON")
            with conn:
                for k in keys:
                    out["links_removed"] += conn.execute("DELETE FROM user_vectors WHERE sha256 = ?", (k,)).rowcount
                    out["vectors_removed"] += conn.execute("DELETE FROM vectors WHERE sha256 = ?", (k,)).rowcount
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            conn.execute("VACUUM")
            for k in keys:
                for table in ("vectors", "user_vectors"):
                    out["remaining"] += conn.execute(
                        f"SELECT COUNT(*) FROM {table} WHERE sha256 = ?", (k,)
                    ).fetchone()[0]
        except sqlite3.OperationalError as exc:
            raise ValueError(f"{path} is not a dense vector cache this release can purge: {exc}") from exc
    finally:
        conn.close()
    return out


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
        max_cache_entries: Optional[int] = None,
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
        self._cache = (
            EmbedCache(cache_root, model, max_entries=max_cache_entries)
            if cache_root is not None
            else None
        )
        self._lock = threading.Lock()
        self._model_lock = threading.Lock()
        # user_id -> (cache_key, owners: list[tuple[rid, msg_idx]], matrix_or_rows)
        self._users: OrderedDict[str, Tuple[Any, List[Tuple[str, int]], Any]] = OrderedDict()

    def _get_embedder(self) -> Any:
        if self._embedder is None:
            with self._model_lock:
                if self._embedder is None:
                    self._embedder = load_embedder(self.model, threads=self._threads)
        return self._embedder

    def _embed_blobs(
        self,
        kind: str,
        texts: Sequence[str],
        *,
        user_key: Optional[str] = None,
    ) -> Dict[bytes, bytes]:
        keys = list(dict.fromkeys(EmbedCache.key(t) for t in texts))
        found = self._cache.get(kind, keys) if self._cache is not None else {}
        if self._cache is not None and user_key is not None and found:
            self._cache.link_user(user_key, kind, list(found.keys()))
        missing: Dict[bytes, str] = {}
        for t in texts:
            k = EmbedCache.key(t)
            if k not in found and k not in missing:
                missing[k] = t
        if missing:
            missing_keys = list(missing.keys())
            missing_texts = [missing[k] for k in missing_keys]
            with self._model_lock:
                if self._embedder is None:
                    self._embedder = load_embedder(self.model, threads=self._threads)
                embedder = self._embedder
                if kind == "q":
                    vecs = [next(iter(embedder.query_embed(t))) for t in missing_texts]
                else:
                    vecs = list(embedder.passage_embed(missing_texts, batch_size=1))
            fresh: List[Tuple[bytes, bytes]] = []
            for k, vec in zip(missing_keys, vecs, strict=True):
                blob = _pack_f32(vec)
                fresh.append((k, blob))
                found[k] = blob
            if self._cache is not None:
                self._cache.put(kind, fresh, user_key=user_key)
        return found

    def invalidate(self, user_id: str) -> None:
        """Drop any cached in-memory piece matrix for ``user_id`` (call after ``add``)."""
        with self._lock:
            self._users.pop(user_id, None)

    def purge_user(self, user_id: str) -> int:
        """Evict ``user_id`` from RAM and prune its unshared vectors from the SQLite cache."""
        with self._lock:
            self._users.pop(user_id, None)
        if self._cache is not None:
            return self._cache.purge_user(EmbedCache.user_key(user_id))
        return 0

    def purge_idle(self, max_idle_s: float, *, now: Optional[float] = None) -> int:
        """Prune idle entries from the SQLite vector cache (if enabled)."""
        if self._cache is not None:
            return self._cache.purge_idle(max_idle_s, now=now)
        return 0

    def close(self) -> None:
        with self._lock:
            self._users.clear()
        if self._cache is not None:
            self._cache.close()

    @staticmethod
    def _fallback_token(by_rid: Mapping[str, Mapping[int, Any]]) -> Tuple[int, str]:
        msg_count = 0
        h = hashlib.sha256()
        for rid in sorted(by_rid):
            lines = by_rid[rid]
            for n in sorted(lines):
                msg_count += 1
                entity = lines[n]
                content = entity.content if hasattr(entity, "content") else str(entity)
                ver = getattr(entity, "version", 0)
                upd = getattr(entity, "updated_at", 0.0)
                h.update(f"{rid}:{n}:{ver}:{upd}:".encode("utf-8"))
                h.update(hashlib.sha256(content.encode("utf-8")).digest())
        return (msg_count, h.hexdigest())

    def _score_matrix(
        self,
        query: str,
        owners: List[Tuple[str, int]],
        matrix: Any,
    ) -> Dict[str, Tuple[float, int]]:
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

    def score_chunks_cached(
        self,
        user_id: str,
        query: str,
        cache_token: Any,
    ) -> Optional[Dict[str, Tuple[float, int]]]:
        """Score ``query`` against a warm cached user matrix matching ``cache_token``, or return ``None``."""
        with self._lock:
            cached = self._users.get(user_id)
            if cached is None or cached[0] != cache_token:
                return None
            self._users.move_to_end(user_id)
            owners, matrix = cached[1], cached[2]
        return self._score_matrix(query, owners, matrix)

    def _build_user_index(
        self,
        user_id: str,
        by_rid: Mapping[str, Mapping[int, Any]],
        *,
        cache_token: Any = None,
    ) -> Tuple[List[Tuple[str, int]], Any]:
        msg_count = sum(len(lines) for lines in by_rid.values())
        key = cache_token if cache_token is not None else self._fallback_token(by_rid)
        with self._lock:
            cached = self._users.get(user_id)
            if cached is not None and cached[0] == key:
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

        ukey = EmbedCache.user_key(user_id)
        blobs = self._embed_blobs("p", piece_texts, user_key=ukey)
        raw_vecs = [blobs[EmbedCache.key(p)] for p in piece_texts]
        try:
            import numpy as np

            mat = np.stack([np.frombuffer(b, dtype=np.float32) for b in raw_vecs]).astype(np.float64)
            norms = np.linalg.norm(mat, axis=1, keepdims=True)
            matrix: Any = mat / np.where(norms > 0.0, norms, 1.0)
        except ImportError:
            matrix = [_unit_vec(_unpack_f32(b)) for b in raw_vecs]

        with self._lock:
            self._users[user_id] = (key, owners, matrix)
            self._users.move_to_end(user_id)
            while len(self._users) > self._max_users:
                self._users.popitem(last=False)
        del msg_count
        return owners, matrix

    def score_chunks(
        self,
        user_id: str,
        query: str,
        by_rid: Mapping[str, Mapping[int, Any]],
        *,
        cache_token: Any = None,
    ) -> Dict[str, Tuple[float, int]]:
        """Return ``rid -> (max_cosine_floored_at_0, best_msg_idx)`` for ``query``."""
        owners, matrix = self._build_user_index(user_id, by_rid, cache_token=cache_token)
        return self._score_matrix(query, owners, matrix)
