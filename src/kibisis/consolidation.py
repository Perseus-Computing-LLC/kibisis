"""Offline attested consolidation engine for Kibisis memory vaults.

Executes non-destructive "Think / Dream" dwell-cycle consolidation:
- Scans for temporal contradictions and proposes bitemporal supersession (never deletion).
- Discovers topical entity clusters and drafts derived candidate abstractions with full provenance.
- Emits cryptographic proof records to the Argus ledger.
Following Attested Neurosymbolic Consolidation (ANC) architecture.
"""

from __future__ import annotations

import json
import time
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from ._anchors import compute_anchor_overlap, extract_anchors
from .admission import MemoryAdmissionGate
from .models import (
    ConsolidationAction,
    ConsolidationProposal,
    EntityEdge,
    EpistemicState,
    MemoryEntity,
)


class ConsolidationEngine:
    """Offline dwell-cycle consolidation engine for Kibisis memory vaults.
    
    Operates during agent idle/dwell cycles to evaluate vault consistency,
    discover conceptual associations, and produce attested consolidation proposals.
    """

    def __init__(
        self,
        model_fn: Optional[Callable[[List[MemoryEntity]], str]] = None,
        overlap_threshold: float = 0.25,
    ) -> None:
        """Initialize consolidation engine.
        
        Args:
            model_fn: Optional callable (e.g. local LLM wrapper) for generating rich synthesis text.
                      If None, deterministic rule-based synthesis is used.
            overlap_threshold: Jaccard similarity threshold on anchors for cluster formation.
        """
        self.model_fn = model_fn
        self.overlap_threshold = overlap_threshold

    def scan_contradictions(
        self,
        vault: Any,
        scope: str = "default",
        as_of: Optional[float] = None,
    ) -> List[ConsolidationProposal]:
        """Scan active entities in the vault for temporal contradictions or corrections.
        
        Detects when a newer entity updates or contradicts an older active entity sharing
        salient anchors, without requiring an explicit supersedes_key at write time.
        """
        entities: List[MemoryEntity] = vault.list_entities(
            scope=scope,
            active_only=True,
            include_unverified=True,
            as_of_valid_time=as_of,
        )

        proposals: List[ConsolidationProposal] = []
        if len(entities) < 2:
            return proposals

        # Pre-extract anchors for each entity
        anchored: List[Tuple[MemoryEntity, Set[str]]] = [
            (e, extract_anchors(e.content)) for e in entities
        ]

        # Sort chronologically by created_at
        anchored.sort(key=lambda item: item[0].created_at)

        for i in range(len(anchored)):
            earlier, anchors_early = anchored[i]
            if earlier.superseded_by is not None:
                continue

            for j in range(i + 1, len(anchored)):
                later, anchors_late = anchored[j]
                if later.supersedes is not None or later.superseded_by is not None:
                    continue

                overlap = compute_anchor_overlap(anchors_early, anchors_late)
                if overlap < self.overlap_threshold:
                    continue

                # Check if later entity exhibits correction markers
                is_correction = any(
                    pattern.search(later.content)
                    for pattern in MemoryAdmissionGate.CORRECTION_PATTERNS
                ) or later.metadata.get("is_correction", False)

                # Heuristic clash check: shared anchors + temporal distance + correction markers
                if is_correction and overlap > 0.0:
                    shared = sorted(list(anchors_early.intersection(anchors_late)))
                    proposal = ConsolidationProposal(
                        action=ConsolidationAction.SUPERSEDE,
                        target_category=later.category,
                        target_key=later.key,
                        source_keys=[f"{earlier.category}:{earlier.key}"],
                        rationale=(
                            f"Entity '{later.key}' indicates an update/correction to earlier active "
                            f"entity '{earlier.key}' over shared anchors: {shared}."
                        ),
                        confidence=min(1.0, 0.7 + overlap * 0.3),
                        epistemic_state=EpistemicState.CANDIDATE,
                        origin="model",
                    )
                    proposals.append(proposal)

        return proposals

    def scan_synthesis_clusters(
        self,
        vault: Any,
        scope: str = "default",
        min_cluster_size: int = 2,
        as_of: Optional[float] = None,
    ) -> List[ConsolidationProposal]:
        """Discover clusters of related un-synthesized entities and propose derived candidate notes.
        
        Identifies dense semantic neighbourhoods that benefit from high-level conceptual summary.
        """
        entities: List[MemoryEntity] = vault.list_entities(
            scope=scope,
            active_only=True,
            include_unverified=True,
            as_of_valid_time=as_of,
        )

        proposals: List[ConsolidationProposal] = []
        if len(entities) < min_cluster_size:
            return proposals

        # Filter out existing synthetic entities to prevent derivation recursion
        base_entities = [
            e for e in entities
            if e.metadata.get("consolidation_type") != "synthesis"
            and not e.metadata.get("derivation_sources")
        ]

        if len(base_entities) < min_cluster_size:
            return proposals

        anchored = [(e, extract_anchors(e.content)) for e in base_entities]

        # Simple greedy anchor clustering
        used_indices: Set[int] = set()
        clusters: List[List[MemoryEntity]] = []

        for i in range(len(anchored)):
            if i in used_indices:
                continue
            cur_cluster = [anchored[i][0]]
            cur_anchors = anchored[i][1]
            if not cur_anchors:
                continue

            for j in range(i + 1, len(anchored)):
                if j in used_indices:
                    continue
                other_anchors = anchored[j][1]
                if compute_anchor_overlap(cur_anchors, other_anchors) >= self.overlap_threshold:
                    cur_cluster.append(anchored[j][0])
                    cur_anchors = cur_anchors.union(other_anchors)
                    used_indices.add(j)

            if len(cur_cluster) >= min_cluster_size:
                used_indices.add(i)
                clusters.append(cur_cluster)

        # Generate proposal for each cluster
        now = int(time.time())
        for idx, cluster in enumerate(clusters):
            source_keys = [f"{e.category}:{e.key}" for e in cluster]
            common_anchors = set.intersection(*(extract_anchors(e.content) for e in cluster))
            topic_label = "_".join(sorted(list(common_anchors))[:2]) if common_anchors else f"cluster_{idx}"
            target_key = f"derived_{topic_label}_{now}_{idx}"

            if self.model_fn:
                content = self.model_fn(cluster)
            else:
                bullets = "\n".join(f"- [{e.key}]: {e.content}" for e in cluster)
                content = (
                    f"Consolidated insight across {len(cluster)} related assertions:\n"
                    f"{bullets}"
                )

            proposal = ConsolidationProposal(
                action=ConsolidationAction.SYNTHESIZE,
                target_category="insight",
                target_key=target_key,
                source_keys=source_keys,
                proposed_content=content,
                rationale=f"Synthesized concept across {len(cluster)} entities sharing topical context.",
                confidence=0.85,
                epistemic_state=EpistemicState.CANDIDATE,
                origin="model",
            )
            proposals.append(proposal)

        return proposals

    def apply_proposal(
        self,
        vault: Any,
        proposal: ConsolidationProposal,
        auto_admit: bool = False,
        author_id: str = "consolidation_engine",
    ) -> Optional[MemoryEntity]:
        """Apply a consolidation proposal to the vault non-destructively.
        
        Args:
            vault: Target SQLiteMemoryVault instance.
            proposal: The proposal to apply.
            auto_admit: If True, promote directly; if False, store as CANDIDATE.
            author_id: Identifier of author applying the proposal.
            
        Returns:
            The created or updated MemoryEntity.
        """
        target_scope = "default"

        if proposal.action == ConsolidationAction.SUPERSEDE:
            # Mark prior entity as superseded and establish relation edge
            if not proposal.source_keys:
                return None
            prior_ref = proposal.source_keys[0]
            if ":" in prior_ref:
                p_cat, p_key = prior_ref.split(":", 1)
            else:
                p_cat, p_key = proposal.target_category, prior_ref

            # Fetch the later entity
            later_ent = vault.get(proposal.target_category, proposal.target_key, scope=target_scope)
            if later_ent is None:
                return None

            # Non-destructively update valid_until on prior entity
            now = time.time()
            vault.mark_superseded(
                category=p_cat,
                key=p_key,
                superseded_by_category=proposal.target_category,
                superseded_by_key=proposal.target_key,
                invalid_at=now,
                scope=target_scope,
                author_id=author_id,
            )

            # Establish explicit supersedes edge in graph
            if hasattr(vault, "add_edge"):
                vault.add_edge(
                    source_category=proposal.target_category,
                    source_key=proposal.target_key,
                    target_category=p_cat,
                    target_key=p_key,
                    relation="supersedes",
                    weight=1.0,
                    valid_from=now,
                    scope=target_scope,
                    origin="model",
                    metadata={"rationale": proposal.rationale},
                )

            return later_ent

        elif proposal.action == ConsolidationAction.SYNTHESIZE:
            state = EpistemicState.VERIFIED.value if auto_admit else EpistemicState.CANDIDATE.value
            metadata = {
                "consolidation_type": "synthesis",
                "derivation_sources": proposal.source_keys,
                "rationale": proposal.rationale,
                "confidence": proposal.confidence,
                "synthesized_at": time.time(),
            }

            ent = vault.put(
                category=proposal.target_category,
                key=proposal.target_key,
                content=proposal.proposed_content or "",
                origin=proposal.origin,
                epistemic_state=state,
                scope=target_scope,
                metadata=metadata,
                author_id=author_id,
            )

            # Link derived entity to all its constituent sources in the graph
            if hasattr(vault, "add_edge"):
                for src in proposal.source_keys:
                    if ":" in src:
                        s_cat, s_key = src.split(":", 1)
                    else:
                        s_cat, s_key = "general", src
                    vault.add_edge(
                        source_category=proposal.target_category,
                        source_key=proposal.target_key,
                        target_category=s_cat,
                        target_key=s_key,
                        relation="derives_from",
                        weight=1.0,
                        scope=target_scope,
                        origin="model",
                        metadata={"derivation_id": proposal.target_key},
                    )

            return ent

        elif proposal.action == ConsolidationAction.LINK:
            if hasattr(vault, "add_edge") and proposal.source_keys:
                src = proposal.source_keys[0]
                s_cat, s_key = src.split(":", 1) if ":" in src else ("general", src)
                vault.add_edge(
                    source_category=s_cat,
                    source_key=s_key,
                    target_category=proposal.target_category,
                    target_key=proposal.target_key,
                    relation=proposal.proposed_relation or "related_to",
                    weight=proposal.confidence,
                    scope=target_scope,
                    origin="model",
                    metadata={"rationale": proposal.rationale},
                )

        return None
