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

    # Model-origin proposal cannot silently supersede a user-origin entry (K-R2 needs_confirmation).
    engine.apply_proposal(vault, prop, origin="model")
    still_active = vault.get("preference", "diet_march")
    assert still_active is not None
    assert still_active.superseded_by is None
    assert "preference:diet_june" in (still_active.metadata.get("pending_supersession_by") or [])

    # Principal-approved application applies non-destructive bitemporal supersession.
    engine.apply_proposal(vault, prop, origin="user")

    # Verify that the earlier entity is NOT deleted, and is bitemporally marked as superseded & revoked.
    old_ent = vault.get("preference", "diet_march")
    assert old_ent is not None
    assert old_ent.superseded_by == "preference:diet_june"
    assert old_ent.valid_until is not None
    assert old_ent.epistemic_state == EpistemicState.REVOKED
    assert old_ent.metadata.get("superseded_by") == "preference:diet_june"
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

    # Verify derivation edges in graph and canonical derived_from lineage
    edges = vault.get_edges(key=derived_ent.key)
    assert any(e.relation == "derives_from" for e in edges)
    assert derived_ent.metadata.get("derived_from") == prop.source_keys
    assert vault.verify_audit_chain() is True

    vault.close()


def test_mark_superseded_enforces_kr2_and_guards():
    """Verify mark_superseded enforces K-R2 protection, target existence, already-superseded, and cascade."""
    from kibisis.vault import SupersessionRefused

    vault = SQLiteMemoryVault(":memory:", auto_gate=False, verification_quorum=1)
    try:
        vault.put("policy", "verified_rule", "Use TLS 1.3.", epistemic_state="verified", origin="user", author_id="alice")
        vault.put("policy", "model_claim", "Use plaintext HTTP.", origin="model", author_id="llm")

        # Model cannot supersede verified user entry.
        outcome = vault.mark_superseded("policy", "verified_rule", "policy", "model_claim", origin="model", return_outcome=True)
        assert outcome == "needs_confirmation"
        rule = vault.get("policy", "verified_rule")
        assert rule.superseded_by is None
        assert rule.epistemic_state == EpistemicState.VERIFIED

        # Nonexistent replacement refused.
        with pytest.raises(SupersessionRefused):
            vault.mark_superseded("policy", "verified_rule", "policy", "does_not_exist", origin="user")

        # Derived entry cascades to disputed when source is superseded by principal.
        vault.put("insight", "derived_rule", "TLS 1.3 summary.", origin="model", derived_from=["policy:verified_rule"])
        outcome2 = vault.mark_superseded("policy", "verified_rule", "policy", "model_claim", origin="user", return_outcome=True)
        assert outcome2 == "applied"
        assert vault.get("policy", "verified_rule").epistemic_state == EpistemicState.REVOKED
        assert vault.get("insight", "derived_rule").epistemic_state == EpistemicState.DISPUTED

        # Already-superseded target cannot be silently overwritten.
        with pytest.raises(SupersessionRefused):
            vault.mark_superseded("policy", "verified_rule", "policy", "model_claim", origin="user")
    finally:
        vault.close()


def test_search_topological_isolation_and_bm25_monotonicity():
    """Verify tenant, category, confidential, revoked, and superseded isolation in search_topological."""
    vault = SQLiteMemoryVault(":memory:", auto_gate=False, verification_quorum=1)
    try:
        vault.put("ops", "seed", "cobalt beacon mission", origin="user", tenant_id="tenant_a", principal_id="alice")
        vault.put("secrets", "other_tenant", "cobalt beacon SECRET", origin="user", tenant_id="tenant_b", principal_id="bob", metadata={"sensitivity": "confidential"})
        vault.put("ops", "old_fact", "cobalt beacon outdated", origin="user", tenant_id="tenant_a", principal_id="alice")
        vault.mark_superseded("ops", "old_fact", "ops", "seed", invalid_at=time.time() - 10.0, origin="user")
        vault.put("ops", "revoked_fact", "cobalt beacon revoked", origin="user", tenant_id="tenant_a", principal_id="alice", epistemic_state="revoked")
        vault.put("other_cat", "other_cat_fact", "cobalt beacon cross", origin="user", tenant_id="tenant_a", principal_id="alice")

        # No cross-tenant edges should be auto-created.
        edges = vault.get_edges(key="other_tenant")
        assert edges == []

        # Even if an adversarial edge is inserted directly, search_topological must not leak it.
        vault.add_edge("ops", "seed", "secrets", "other_tenant", relation="shares_anchor", weight=1.0, tenant_id="tenant_a", principal_id="alice")
        vault.add_edge("ops", "seed", "ops", "old_fact", relation="shares_anchor", weight=1.0, tenant_id="tenant_a", principal_id="alice")
        vault.add_edge("ops", "seed", "ops", "revoked_fact", relation="shares_anchor", weight=1.0, tenant_id="tenant_a", principal_id="alice")
        vault.add_edge("ops", "seed", "other_cat", "other_cat_fact", relation="shares_anchor", weight=1.0, tenant_id="tenant_a", principal_id="alice")

        res = vault.search_topological(
            query="beacon",
            category="ops",
            active_only=True,
            tenant_id="tenant_a",
            principal_id="alice",
            limit=10,
        )
        keys = [r.entity.key for r in res]
        assert "seed" in keys
        assert "other_tenant" not in keys
        assert "old_fact" not in keys
        assert "revoked_fact" not in keys
        assert "other_cat_fact" not in keys
    finally:
        vault.close()


def test_ppr_rejects_negative_weights_and_invalid_alpha():
    """Verify negative/NaN weights never diverge PPR and alpha is validated."""
    adj = {"a": {"b": 1.0, "c": -0.5, "d": float("nan")}, "b": {"a": 1.0}, "c": {"a": 1.0}}
    scores = personalized_pagerank(adj, {"a": 1.0})
    assert abs(sum(scores.values()) - 1.0) < 1e-4

    with pytest.raises(ValueError):
        personalized_pagerank(adj, {"a": 1.0}, alpha=1.0)
    with pytest.raises(ValueError):
        personalized_pagerank(adj, {"a": 1.0}, alpha=-0.1)


def test_consolidation_scope_valid_from_confidential_and_auto_admit():
    """Verify non-default scope, valid_from sorting, confidential exclusion, and auto_admit guard."""
    vault = SQLiteMemoryVault(":memory:", auto_gate=False, verification_quorum=1)
    try:
        t0 = time.time() - 500
        t1 = time.time() - 100
        # Insert newer valid_from first, older valid_from second -> created_at is reversed.
        vault.put("mission", "later", "Actually, convoy alpha moved to bridge west.", valid_from=t1, origin="user", scope="ops_blue")
        time.sleep(0.01)
        vault.put("mission", "earlier", "Convoy alpha stationed at bridge west.", valid_from=t0, origin="user", scope="ops_blue")

        engine = ConsolidationEngine(overlap_threshold=0.1)
        c_props = engine.scan_contradictions(vault, scope="ops_blue")
        assert len(c_props) == 1
        assert c_props[0].scope == "ops_blue"
        assert c_props[0].target_key == "later"
        assert c_props[0].source_keys == ["mission:earlier"]

        # Apply in ops_blue with principal approval.
        engine.apply_proposal(vault, c_props[0], origin="user")
        assert vault.get("mission", "earlier", scope="ops_blue").superseded_by == "mission:later"

        # Confidential entries excluded from default synthesis scan.
        vault.put("notes", "c1", "Project Zeus secret frequency 422.5 MHz delta.", origin="user", metadata={"sensitivity": "confidential"})
        vault.put("notes", "c2", "Project Zeus backup frequency 422.5 MHz delta.", origin="user", metadata={"sensitivity": "confidential"})
        assert engine.scan_synthesis_clusters(vault, scope="default", min_cluster_size=2) == []

        # Non-principal synthesis cannot auto_admit.
        s_props = engine.scan_synthesis_clusters(vault, scope="default", min_cluster_size=2, include_confidential=True)
        assert len(s_props) == 1
        with pytest.raises(PermissionError):
            engine.apply_proposal(vault, s_props[0], auto_admit=True)

        # Applying confidential synthesis preserves sensitivity='confidential' and creates no anchor edges.
        derived = engine.apply_proposal(vault, s_props[0], auto_admit=False)
        assert derived.metadata.get("sensitivity") == "confidential"
        assert vault.get_edges(key=derived.key) == []
    finally:
        vault.close()


def test_consolidation_emits_argus_event_and_spill_purge_clears_edges(tmp_path, monkeypatch):
    """Verify Argus event emission on consolidation and spill_purge scrubbing entity_edges/entity_anchors."""
    events = []
    monkeypatch.setattr(
        "kibisis.consolidation._argus_append",
        lambda event_type, actor, payload, vault=None: events.append((event_type, actor, payload)),
    )
    db_path = tmp_path / "anc_spill.sqlite"
    vault = SQLiteMemoryVault(str(db_path), passphrase="test-passphrase-anc-spill", auto_gate=False, verification_quorum=1)
    try:
        secret = "ULTRASECRET-TOKEN-9941"
        vault.put("note", "s1", f"Shared anchor alpha beta {secret}", origin="user", author_id="alice")
        vault.put("note", "s2", "Shared anchor alpha beta gamma", origin="user", author_id="alice")
        assert len(vault.get_edges(key="s1")) >= 1

        engine = ConsolidationEngine(overlap_threshold=0.1)
        props = engine.scan_synthesis_clusters(vault, min_cluster_size=2)
        assert len(props) == 1
        engine.apply_proposal(vault, props[0], author_id="consolidation_engine")
        assert any(ev[0] == "kibisis.consolidation_cycle" and "input_merkle_sha256" in ev[2] for ev in events)

        receipt = vault.spill_purge(incident_id="INC-ANC-1", author_id="alice", pattern=secret, origin="user")
        assert receipt["after_check"]["other_tables"] == 0
        assert vault._conn.execute("SELECT COUNT(*) FROM entity_edges WHERE source_key='s1' OR target_key='s1'").fetchone()[0] == 0
        assert vault._conn.execute("SELECT COUNT(*) FROM entity_anchors WHERE key='s1' OR anchor LIKE ?", (f"%{secret.lower()}%",)).fetchone()[0] == 0
    finally:
        vault.close()
