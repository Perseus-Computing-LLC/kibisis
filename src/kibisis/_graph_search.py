"""Pure-Python sparse Personalized PageRank (PPR) for topological memory retrieval.

Implements sub-millisecond graph spreading activation over associative memory graphs
without external matrix libraries or C-extensions, following:
- HippoRAG 2: Neurobiologically Inspired Associative Memory (arXiv:2502.14802)
- Zero-Generative-Token Topological Retrieval (arXiv:2612.48131)
"""

from __future__ import annotations

import math
from typing import Dict, List, Set, Tuple


def personalized_pagerank(
    adj: Dict[str, Dict[str, float]],
    seed_weights: Dict[str, float],
    alpha: float = 0.85,
    max_iter: int = 20,
    tol: float = 1e-4,
) -> Dict[str, float]:
    """Compute sparse Personalized PageRank over an adjacency graph.

    Args:
        adj: Adjacency map where adj[source][target] = weight (must be > 0 and finite).
        seed_weights: Non-negative preference vector over seed nodes.
        alpha: Teleport damping factor in [0.0, 1.0) (share of walk following edges vs teleporting).
        max_iter: Maximum power iterations (>= 1).
        tol: L1 convergence tolerance (> 0).

    Returns:
        Mapping of node identifier to stationary probability score.
    """
    if not (math.isfinite(alpha) and 0.0 <= alpha < 1.0):
        raise ValueError(f"alpha must be finite and in [0.0, 1.0), got {alpha!r}")
    if max_iter < 1:
        raise ValueError(f"max_iter must be >= 1, got {max_iter!r}")
    if not (math.isfinite(tol) and tol > 0.0):
        raise ValueError(f"tol must be finite and > 0, got {tol!r}")
    if not seed_weights:
        return {}

    # Normalize seed preference vector (ignore non-positive or non-finite entries)
    clean_seeds = {
        node: float(weight)
        for node, weight in seed_weights.items()
        if math.isfinite(weight) and weight > 0.0
    }
    total_seed_weight = sum(clean_seeds.values())
    if total_seed_weight <= 0.0:
        return {}

    teleport: Dict[str, float] = {
        node: weight / total_seed_weight
        for node, weight in clean_seeds.items()
    }

    # Collect all reachable nodes and out-degrees
    all_nodes: Set[str] = set(teleport.keys())
    out_sums: Dict[str, float] = {}

    # Inverted adjacency for pull updates: in_edges[target] = [(source, weight), ...]
    in_edges: Dict[str, List[Tuple[str, float]]] = {}

    for src, neighbors in adj.items():
        all_nodes.add(src)
        pos_edges = [
            (tgt, float(w))
            for tgt, w in neighbors.items()
            if isinstance(w, (int, float)) and not isinstance(w, bool) and math.isfinite(w) and w > 0.0
        ]
        s = sum(w for _, w in pos_edges)
        if s > 0.0:
            out_sums[src] = s
            for tgt, w in pos_edges:
                all_nodes.add(tgt)
                in_edges.setdefault(tgt, []).append((src, w))

    if not all_nodes:
        return {}

    # Initialize state vector p = teleport
    p: Dict[str, float] = {node: teleport.get(node, 0.0) for node in all_nodes}

    for _ in range(max_iter):
        p_next: Dict[str, float] = {}
        dangling_sum = 0.0

        # Calculate dangling node mass (nodes with no outbound edges)
        for node, score in p.items():
            if node not in out_sums:
                dangling_sum += score

        # Update scores via incoming transitions
        for node in all_nodes:
            incoming_score = 0.0
            if node in in_edges:
                for src, weight in in_edges[node]:
                    src_out = out_sums.get(src, 1.0)
                    incoming_score += p[src] * (weight / src_out)

            # Standard PPR update with teleport + redistributed dangling mass
            teleport_prob = teleport.get(node, 0.0)
            p_next[node] = (
                (1.0 - alpha) * teleport_prob
                + alpha * (incoming_score + dangling_sum * teleport_prob)
            )

        # Check L1 convergence
        diff = sum(abs(p_next[n] - p[n]) for n in all_nodes)
        p = p_next
        if diff < tol:
            break

    # Filter out nodes with negligible probability
    return {n: score for n, score in p.items() if score > 1e-6}
