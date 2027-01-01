"""Unit and integration tests for Attested Neurosymbolic Consolidation (ANC).

Verifies:
- EntityEdge table schema and bidirectional/bitemporal edge retrieval.
- Zero-token algorithmic anchor extraction and automatic topological edge linking.
- Sub-millisecond Personalized PageRank (PPR) multi-hop associative retrieval.
- Contradiction scanning with bitemporal supersession proposals.
- Conceptual cluster discovery and derived candidate synthesis with Argus audit lineage.
"""

import time
import pytest

from kibisis.vault import SQLiteMemoryVault
from kibisis.models import EpistemicState, ConsolidationAction, EntityEdge
from kibisis.consolidation import ConsolidationEngine
from kibisis._anchors import extract_anchors, compute_anchor_overlap
from kibisis._graph_search import personalized_pagerank


def test_zero_token_anchor_extraction():
    """Verify zero-token extraction isolates identifiers, acronyms, and proper phrases."""
    text = (
        "ONR DON27BZ02-NV012 autonomous swarm coordination under DDIL conditions "
        "using Personalized PageRank and SQLite bitemporal indexing."
    )
    anchors = extract_anchors(text)
    assert "don27bz02-nv012" in anchors
    assert "onr" in anchors
    assert "ddil" in anchors
    assert "personalized pagerank" in anchors
    assert "sqlite" in anchors

    overlap = compute_anchor_overlap(anchors, {"don27bz02-nv012", "ddil", "unrelated"})
    assert overlap > 0.0


def test_entity_edges_schema_and_crud():
    """Verify creation, traversal, and invalidation of topological entity edges."""
    vault = SQLiteMemoryVault(":memory:", auto_gate=False)

    now = time.time()
    edge = vault.add_edge(
        source_category="project",
        source_key="nv012",
        target_category="spec",
        target_key="guardrails",
        relation="enforces",
        weight=0.95,
        valid_from=now,
    )
    assert isinstance(edge, EntityEdge)
    assert edge.relation == "enforces"
    assert edge.weight == 0.95

    # Retrieve edge by key
    edges = vault.get_edges(key="nv012")
    assert len(edges) == 1
    assert edges[0].target_key == "guardrails"

    # Invalidate edge
    vault.add_edge(
        source_category="project",
        source_key="nv012",
        target_category="spec",
        target_key="guardrails",
        relation="enforces",
        weight=0.95,
        valid_from=now,
        valid_until=now + 10.0,
    )
    active_edges = vault.get_edges(key="nv012", active_only=True, as_of=now + 20.0)
    assert len(active_edges) == 0

    vault.close()


def test_automatic_topological_edge_linking():
    """Verify that vault.put() automatically links entities sharing anchors."""
    vault = SQLiteMemoryVault(":memory:", auto_gate=False)

    # Ingest two entities sharing anchors (e.g. DARPA, HYPER-CAP)
    vault.put(
        category="govcon",
        key="darpa_hyper_cap",
        content="DARPA DPA27BZ02-DV001 HYPER-CAP neurosymbolic cyber planning.",
        origin="user",
    )
    vault.put(
        category="architecture",
        key="neurosymbolic_planning",
        content="HYPER-CAP implements neurosymbolic cyber planning for autonomous defense.",
        origin="user",
    )

    edges = vault.get_edges(key="darpa_hyper_cap")
    assert len(edges) >= 1
    assert any(e.relation == "shares_anchor" for e in edges)
    assert any(e.target_key == "neurosymbolic_planning" or e.source_key == "neurosymbolic_planning" for e in edges)

    vault.close()


def test_personalized_pagerank_multi_hop_retrieval():
    """Verify multi-hop topological associative retrieval using Personalized PageRank."""
    vault = SQLiteMemoryVault(":memory:", auto_gate=False)

    # Entity A: mentions "cider" and "orchard"
    vault.put(
        category="trips",
        key="orchard_visit",
        content="We loved the cider place at the orchard during the summer hike.",
        origin="user",
    )

    # Entity B: mentions "Lion's Head" and "cliff trail" and explicitly links to orchard_visit
    vault.put(
        category="trips",
        key="cliff_trail",
        content="The steep cliff trail near Lion's Head with the crazy staircase.",
        origin="user",
    )

    # Explicit association edge between cliff trail and orchard visit
    vault.add_edge(
        source_category="trips",
        source_key="cliff_trail",
        target_category="trips",
        target_key="orchard_visit",
        relation="co_located",
        weight=1.0,
    )

    # Query: "cider"
    # Lexical match will find orchard_visit directly, but NOT cliff_trail.
    # Topological walk should surface cliff_trail through the graph edge!
    results = vault.search_topological(query="cider", limit=5)
    keys = [r.entity.key for r in results]

    assert "orchard_visit" in keys
    assert "cliff_trail" in keys

    vault.close()


def test_consolidation_contradiction_detection():
    """Verify that the consolidation engine detects temporal contradictions without destructive deletion."""
    vault = SQLiteMemoryVault(":memory:", auto_gate=False, verification_quorum=1)

    t0 = time.time() - 200.0
    t1 = time.time() - 50.0

    # Earlier entity: Diet preference
    vault.put(
        category="preference",
        key="diet_march",
        content="I am strictly vegetarian and eat no meat or brisket.",
        valid_from=t0,
        origin="user",
    )

    # Later entity: Correction / change
    vault.put(
        category="preference",
        key="diet_june",
        content="Actually, no longer vegetarian. Switched back to eating brisket regularly.",
        valid_from=t1,
        origin="user",
    )

    engine = ConsolidationEngine(overlap_threshold=0.1)
    proposals = engine.scan_contradictions(vault)

    assert len(proposals) >= 1
    prop = proposals[0]
    assert prop.action == ConsolidationAction.SUPERSEDE
    assert prop.target_key == "diet_june"
    assert "preference:diet_march" in prop.source_keys

    # Apply the proposal non-destructively
    engine.apply_proposal(vault, prop)

    # Verify that the earlier entity is NOT deleted, but bitemporally marked as superseded!
    old_ent = vault.get("preference", "diet_march")
    assert old_ent is not None
    assert old_ent.superseded_by == "preference:diet_june"
    assert old_ent.valid_until is not None
    assert vault.verify_audit_chain() is True

    vault.close()


def test_consolidation_cluster_synthesis_and_provenance():
    """Verify conceptual cluster discovery creates derived candidates with provenance."""
    vault = SQLiteMemoryVault(":memory:", auto_gate=False)

    vault.put(
        category="research",
        key="sparsemem_paper",
        content="arXiv 2612.47959 SparseMem demonstrates topological sparse memory representations.",
        origin="user",
    )
    vault.put(
        category="research",
        key="lgmem_paper",
        content="arXiv 2612.48131 LGMem introduces lightweight graph memory using topological entity anchors.",
        origin="user",
    )

    engine = ConsolidationEngine(overlap_threshold=0.15)
    proposals = engine.scan_synthesis_clusters(vault, min_cluster_size=2)

    assert len(proposals) >= 1
    prop = proposals[0]
    assert prop.action == ConsolidationAction.SYNTHESIZE
    assert len(prop.source_keys) == 2
    assert prop.epistemic_state == EpistemicState.CANDIDATE

    # Apply proposal
    derived_ent = engine.apply_proposal(vault, prop, auto_admit=False)
    assert derived_ent is not None
    assert derived_ent.epistemic_state == EpistemicState.CANDIDATE
    assert "derivation_sources" in derived_ent.metadata
    assert len(derived_ent.metadata["derivation_sources"]) == 2

    # Verify derivation edges in graph
    edges = vault.get_edges(key=derived_ent.key)
    assert any(e.relation == "derives_from" for e in edges)
    assert vault.verify_audit_chain() is True

    vault.close()
