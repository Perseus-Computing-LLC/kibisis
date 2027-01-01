"""Offline attested consolidation engine for Kibisis memory vaults.

Executes non-destructive "Think / Dream" dwell-cycle consolidation:
- Scans for temporal contradictions and proposes bitemporal supersession (never deletion).
- Discovers topical entity clusters and drafts derived candidate abstractions with full provenance.
- Emits cryptographic proof records to the Argus ledger via ``_argus_append``.
Following Attested Neurosymbolic Consolidation (ANC) architecture.
"""

from __future__ import annotations

import hashlib
import time
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from ._anchors import compute_anchor_overlap, extract_anchors
from ._vault_audit import _argus_append
from ._vault_review import origin_class_of
from .admission import MemoryAdmissionGate
from .models import (
    ConsolidationAction,
    ConsolidationProposal,
    EpistemicState,
    MemoryEntity,
)


def _is_confidential(entity: MemoryEntity) -> bool:
    meta = entity.metadata or {}
    return str(meta.get("sensitivity") or "").lower() == "confidential"


def _effective_time(entity: MemoryEntity) -> float:
    return entity.valid_from if entity.valid_from is not None else entity.created_at


def _input_merkle_sha256(source_keys: List[str], content_digests: Dict[str, str]) -> str:
    """Compute a deterministic SHA-256 commitment over sorted input entity refs and value digests."""
    h = hashlib.sha256()
    for ref in sorted(source_keys):
        digest = content_digests.get(ref, "")
        h.update(ref.encode("utf-8"))
        h.update(b"\x00")
        h.update(digest.encode("utf-8"))
        h.update(b"\n")
    return h.hexdigest()


def _parse_ref(ref: str, default_category: str = "general") -> Tuple[str, str]:
    if ":" in ref:
        cat, key = ref.split(":", 1)
        return cat, key
    return default_category, ref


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
        include_confidential: bool = False,
    ) -> List[ConsolidationProposal]:
        """Scan active entities in the vault for temporal contradictions or corrections.

        Detects when a newer entity (by ``valid_from`` falling back to ``created_at``) updates
        or contradicts an older active entity sharing salient anchors, without requiring an
        explicit ``supersedes_key`` at write time.
        """
        entities: List[MemoryEntity] = vault.list_entities(
            scope=scope,
            active_only=True,
            include_unverified=True,
            as_of_valid_time=as_of,
        )
        if not include_confidential:
            entities = [e for e in entities if not _is_confidential(e)]

        proposals: List[ConsolidationProposal] = []
        if len(entities) < 2:
            return proposals

        # Pre-extract anchors for each entity and order chronologically by effective valid time.
        anchored: List[Tuple[MemoryEntity, Set[str]]] = [
            (e, extract_anchors(e.content)) for e in entities
        ]
        anchored.sort(key=lambda item: (_effective_time(item[0]), item[0].created_at))

        for i in range(len(anchored)):
            earlier, anchors_early = anchored[i]
            if earlier.superseded_by is not None:
                continue

            for j in range(i + 1, len(anchored)):
                later, anchors_late = anchored[j]
                if later.supersedes is not None or later.superseded_by is not None:
                    continue
                if earlier.metadata.get("tenant_id") != later.metadata.get("tenant_id"):
                    continue
                if earlier.metadata.get("principal_id") != later.metadata.get("principal_id"):
                    continue

                overlap = compute_anchor_overlap(anchors_early, anchors_late)
                if overlap < self.overlap_threshold:
                    continue

                # Check if later entity exhibits correction markers
                is_correction = any(
                    pattern.search(later.content)
                    for pattern in MemoryAdmissionGate.CORRECTION_PATTERNS
                ) or bool(later.metadata.get("is_correction", False))

                if is_correction and overlap > 0.0:
                    shared = sorted(anchors_early.intersection(anchors_late))
                    proposal = ConsolidationProposal(
                        action=ConsolidationAction.SUPERSEDE,
                        scope=scope,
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
        include_confidential: bool = False,
    ) -> List[ConsolidationProposal]:
        """Discover clusters of related un-synthesized entities and propose derived candidate notes.

        Identifies dense semantic neighbourhoods that benefit from high-level conceptual summary.
        Confidential entries are excluded by default so private material is never folded into
        normal-visibility synthesized notes.
        """
        entities: List[MemoryEntity] = vault.list_entities(
            scope=scope,
            active_only=True,
            include_unverified=True,
            as_of_valid_time=as_of,
        )
        if not include_confidential:
            entities = [e for e in entities if not _is_confidential(e)]

        proposals: List[ConsolidationProposal] = []
        if len(entities) < min_cluster_size:
            return proposals

        # Filter out existing synthetic entities to prevent derivation recursion
        base_entities = [
            e for e in entities
            if e.metadata.get("consolidation_type") != "synthesis"
            and not e.metadata.get("derivation_sources")
            and not e.metadata.get("derived_from")
        ]

        if len(base_entities) < min_cluster_size:
            return proposals

        anchored = [(e, extract_anchors(e.content)) for e in base_entities]

        # Simple greedy anchor clustering within matching tenant/principal partitions
        used_indices: Set[int] = set()
        clusters: List[List[MemoryEntity]] = []

        for i in range(len(anchored)):
            if i in used_indices:
                continue
            seed_ent, cur_anchors = anchored[i]
            if not cur_anchors:
                continue
            seed_tenant = seed_ent.metadata.get("tenant_id")
            seed_principal = seed_ent.metadata.get("principal_id")
            cur_cluster = [seed_ent]

            for j in range(i + 1, len(anchored)):
                if j in used_indices:
                    continue
                other_ent, other_anchors = anchored[j]
                if other_ent.metadata.get("tenant_id") != seed_tenant:
                    continue
                if other_ent.metadata.get("principal_id") != seed_principal:
                    continue
                if compute_anchor_overlap(cur_anchors, other_anchors) >= self.overlap_threshold:
                    cur_cluster.append(other_ent)
                    cur_anchors = cur_anchors.union(other_anchors)
                    used_indices.add(j)

            if len(cur_cluster) >= min_cluster_size:
                used_indices.add(i)
                clusters.append(cur_cluster)

        now = int(time.time())
        for idx, cluster in enumerate(clusters):
            source_keys = [f"{e.category}:{e.key}" for e in cluster]
            common_anchors = set.intersection(*(extract_anchors(e.content) for e in cluster))
            topic_label = "_".join(sorted(common_anchors)[:2]) if common_anchors else f"cluster_{idx}"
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
                scope=scope,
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
        origin: Optional[str] = None,
    ) -> Optional[MemoryEntity]:
        """Apply a consolidation proposal to the vault non-destructively.

        Args:
            vault: Target SQLiteMemoryVault instance.
            proposal: The proposal to apply.
            auto_admit: Only permitted for principal-origin proposals; raises PermissionError otherwise.
            author_id: Identifier of author applying the proposal.
            origin: Effective origin for the write/supersession (defaults to ``proposal.origin``).

        Returns:
            The created or updated MemoryEntity, or ``None`` if target missing / action is LINK.
        """
        target_scope = proposal.scope or "default"
        eff_origin = origin if origin is not None else proposal.origin

        # Collect content digests for the Argus Merkle root commitment without logging raw text.
        source_digests: Dict[str, str] = {}
        any_confidential = False
        source_tenant: Optional[str] = None
        source_principal: Optional[str] = None
        for idx, ref in enumerate(proposal.source_keys):
            s_cat, s_key = _parse_ref(ref, default_category=proposal.target_category)
            s_ent = vault.get(s_cat, s_key, scope=target_scope)
            if s_ent is not None:
                source_digests[ref] = hashlib.sha256(s_ent.content.encode("utf-8")).hexdigest()
                if _is_confidential(s_ent):
                    any_confidential = True
                if idx == 0:
                    source_tenant = s_ent.metadata.get("tenant_id")
                    source_principal = s_ent.metadata.get("principal_id")
        input_root = _input_merkle_sha256(proposal.source_keys, source_digests)

        if proposal.action == ConsolidationAction.SUPERSEDE:
            if not proposal.source_keys:
                return None
            p_cat, p_key = _parse_ref(proposal.source_keys[0], default_category=proposal.target_category)

            later_ent = vault.get(proposal.target_category, proposal.target_key, scope=target_scope)
            if later_ent is None:
                return None

            now = time.time()
            outcome = vault.mark_superseded(
                category=p_cat,
                key=p_key,
                superseded_by_category=proposal.target_category,
                superseded_by_key=proposal.target_key,
                invalid_at=now,
                scope=target_scope,
                author_id=author_id,
                origin=eff_origin,
                return_outcome=True,
            )

            if outcome == "applied" and hasattr(vault, "add_edge"):
                vault.add_edge(
                    source_category=proposal.target_category,
                    source_key=proposal.target_key,
                    target_category=p_cat,
                    target_key=p_key,
                    relation="supersedes",
                    weight=1.0,
                    valid_from=now,
                    scope=target_scope,
                    origin=eff_origin,
                    metadata={"rationale": proposal.rationale},
                    tenant_id=later_ent.metadata.get("tenant_id"),
                    principal_id=later_ent.metadata.get("principal_id"),
                )

            _argus_append(
                "kibisis.consolidation_cycle",
                author_id,
                {
                    "action": proposal.action.value,
                    "scope": target_scope,
                    "target_ref": f"{proposal.target_category}:{proposal.target_key}",
                    "source_count": len(proposal.source_keys),
                    "input_merkle_sha256": input_root,
                    "origin": eff_origin,
                    "confidence_bp": int(round(proposal.confidence * 10000)),
                    "outcome": outcome or "unknown",
                },
                vault=vault,
            )
            return later_ent

        elif proposal.action == ConsolidationAction.SYNTHESIZE:
            if auto_admit and origin_class_of(eff_origin) != "principal":
                raise PermissionError(
                    f"non-principal synthesis proposal (origin={eff_origin!r}) cannot be auto-admitted; "
                    "a principal must review and promote it."
                )
            state = EpistemicState.VERIFIED.value if auto_admit else EpistemicState.CANDIDATE.value
            metadata: Dict[str, Any] = {
                "consolidation_type": "synthesis",
                "derivation_sources": list(proposal.source_keys),
                "rationale": proposal.rationale,
                "confidence": proposal.confidence,
                "synthesized_at": time.time(),
            }
            if any_confidential:
                metadata["sensitivity"] = "confidential"

            ent = vault.put(
                category=proposal.target_category,
                key=proposal.target_key,
                content=proposal.proposed_content or "",
                origin=eff_origin,
                epistemic_state=state,
                scope=target_scope,
                tenant_id=source_tenant,
                principal_id=source_principal,
                derived_from=list(proposal.source_keys),
                metadata=metadata,
                author_id=author_id,
            )

            # Link derived entity to all its constituent sources (unless confidential)
            if not any_confidential and hasattr(vault, "add_edge"):
                for src in proposal.source_keys:
                    s_cat, s_key = _parse_ref(src, default_category="general")
                    vault.add_edge(
                        source_category=proposal.target_category,
                        source_key=proposal.target_key,
                        target_category=s_cat,
                        target_key=s_key,
                        relation="derives_from",
                        weight=1.0,
                        scope=target_scope,
                        origin=eff_origin,
                        metadata={"derivation_id": proposal.target_key},
                        tenant_id=source_tenant,
                        principal_id=source_principal,
                    )

            _argus_append(
                "kibisis.consolidation_cycle",
                author_id,
                {
                    "action": proposal.action.value,
                    "scope": target_scope,
                    "target_ref": f"{proposal.target_category}:{proposal.target_key}",
                    "source_count": len(proposal.source_keys),
                    "input_merkle_sha256": input_root,
                    "origin": eff_origin,
                    "epistemic_state": ent.epistemic_state.value,
                    "confidence_bp": int(round(proposal.confidence * 10000)),
                    "outcome": "applied",
                },
                vault=vault,
            )
            return ent

        elif proposal.action == ConsolidationAction.LINK:
            if hasattr(vault, "add_edge") and proposal.source_keys:
                s_cat, s_key = _parse_ref(proposal.source_keys[0], default_category="general")
                vault.add_edge(
                    source_category=s_cat,
                    source_key=s_key,
                    target_category=proposal.target_category,
                    target_key=proposal.target_key,
                    relation=proposal.proposed_relation or "related_to",
                    weight=proposal.confidence,
                    scope=target_scope,
                    origin=eff_origin,
                    metadata={"rationale": proposal.rationale},
                    tenant_id=source_tenant,
                    principal_id=source_principal,
                )
                _argus_append(
                    "kibisis.consolidation_cycle",
                    author_id,
                    {
                        "action": proposal.action.value,
                        "scope": target_scope,
                        "target_ref": f"{proposal.target_category}:{proposal.target_key}",
                        "source_count": len(proposal.source_keys),
                        "input_merkle_sha256": input_root,
                        "origin": eff_origin,
                        "confidence_bp": int(round(proposal.confidence * 10000)),
                        "outcome": "applied",
                    },
                    vault=vault,
                )
            return None

        elif proposal.action == ConsolidationAction.RETIRE:
            raise NotImplementedError(
                "ConsolidationAction.RETIRE is not yet implemented; use SUPERSEDE or explicit operator archive."
            )

        return None
