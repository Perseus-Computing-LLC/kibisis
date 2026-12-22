"""Lineage bounds: the check follows ``derived_from`` through every recorded ancestor, fails closed on
lineage marked unknown, and holds on ``get()`` and ``list_entities()`` as on the search paths.

The cases follow the reclassified-source fixture (R3: grandparent -> summary -> transform; R8: lineage
the host could not record) from https://github.com/sangaraju1988/amu-mem0 (fixtures/reclassification).
"""

import pytest

from kibisis import LINEAGE_UNKNOWN, SQLiteMemoryVault


def _keys_on_every_path(vault, query, **bounds):
    """The keys each read path returns for ``query`` under ``bounds``."""
    out = {
        "search": {r.entity.key for r in vault.search(query, limit=50, include_unverified=True, **bounds)},
        "search_keys": {h.key for h in vault.search_keys(query, limit=50, include_unverified=True, **bounds)},
        "list_entities": {e.key for e in vault.list_entities(category="fx", include_unverified=True, **bounds)},
    }
    rec = vault.recall(query, limit=50, **bounds)
    out["recall"] = {i.entity.key for i in rec.results} if hasattr(rec, "results") else {i.entity.key for i in rec}
    return out


@pytest.fixture
def chain():
    """G (restricted source) -> P (summary of G) -> GC (transform of P)."""
    v = SQLiteMemoryVault(":memory:")
    v.put("fx", "G", "grandparent ledger quarterly spend", origin="user")
    v.put("fx", "P", "summary ledger quarterly spend", origin="user", derived_from=["fx:G"])
    v.put("fx", "GC", "transform ledger quarterly spend", origin="user", derived_from=["fx:P"])
    yield v
    v.close()


def test_grandchild_is_denied_when_an_ancestor_beyond_its_direct_parent_is_not_authorized(chain):
    paths = _keys_on_every_path(chain, "ledger", authorized_lineage_roots=["fx:P", "fx:GC"])
    for path, keys in paths.items():
        assert "GC" not in keys, path
        assert "P" not in keys, path


def test_grandchild_is_allowed_when_every_ancestor_is_authorized(chain):
    paths = _keys_on_every_path(chain, "ledger", authorized_lineage_roots=["fx:G", "fx:P"])
    for path, keys in paths.items():
        assert {"G", "P", "GC"} <= keys, path


def test_ancestry_is_read_at_query_time_so_a_rewritten_parent_moves_the_bound(chain):
    chain.put("fx", "G2", "second source ledger", origin="user")
    chain.put("fx", "P", "summary ledger quarterly spend", origin="user", derived_from=["fx:G2"])
    keys = {r.entity.key for r in chain.search("transform", authorized_lineage_roots=["fx:G", "fx:P"])}
    assert "GC" not in keys
    keys = {r.entity.key for r in chain.search("transform", authorized_lineage_roots=["fx:G2", "fx:P"])}
    assert "GC" in keys


def test_get_applies_the_bounds_before_it_opens_the_entry(chain):
    assert chain.get("fx", "GC", authorized_lineage_roots=["fx:P"]) is None
    assert chain.get("fx", "GC", authorized_lineage_roots=["fx:G", "fx:P"]).key == "GC"
    assert chain.get("fx", "GC").key == "GC"  # no bound named: unchanged


def test_get_and_list_entities_apply_the_tenant_and_principal_bounds():
    v = SQLiteMemoryVault(":memory:")
    v.put("fx", "a", "tenant entry", origin="user", tenant_id="acme", principal_id="bo")
    assert v.get("fx", "a", tenant_id="globex") is None
    assert v.get("fx", "a", principal_id="al") is None
    assert v.get("fx", "a", tenant_id="acme", principal_id="bo").key == "a"
    assert [e.key for e in v.list_entities(category="fx", include_unverified=True, tenant_id="globex")] == []
    assert [e.key for e in v.list_entities(category="fx", include_unverified=True, tenant_id="acme")] == ["a"]
    v.close()


def test_unknown_lineage_is_denied_under_any_lineage_bound_and_so_are_its_descendants():
    v = SQLiteMemoryVault(":memory:")
    v.put("fx", "P", "headcount source", origin="user")
    v.put("fx", "C", "headcount summary", origin="user", derived_from=[LINEAGE_UNKNOWN])
    v.put("fx", "D", "headcount digest", origin="user", derived_from=["fx:C"])
    everything = ["fx:P", "fx:C", "fx:D", LINEAGE_UNKNOWN]
    for path, keys in _keys_on_every_path(v, "headcount", authorized_lineage_roots=everything).items():
        assert "C" not in keys and "D" not in keys, path
        assert "P" in keys, path
    assert v.get("fx", "C", authorized_lineage_roots=everything) is None
    # With no lineage bound named, nothing is enforced and the entries read as before.
    assert {r.entity.key for r in v.search("headcount")} >= {"P", "C", "D"}
    v.close()


def test_a_lineage_cycle_terminates():
    v = SQLiteMemoryVault(":memory:")
    v.put("fx", "A", "loop alpha", origin="user", derived_from=["fx:B"])
    v.put("fx", "B", "loop beta", origin="user", derived_from=["fx:A"])
    assert {r.entity.key for r in v.search("loop", match="any", authorized_lineage_roots=["fx:A", "fx:B"])} == {"A", "B"}
    assert {r.entity.key for r in v.search("loop", match="any", authorized_lineage_roots=["fx:A"])} == set()
    v.close()


def test_derived_from_given_as_one_string_in_metadata_is_one_ref():
    v = SQLiteMemoryVault(":memory:")
    v.put("fx", "S", "string lineage source", origin="user")
    v.put("fx", "T", "string lineage target", origin="user", metadata={"derived_from": "fx:S"})
    assert {r.entity.key for r in v.search("target", authorized_lineage_roots=["fx:S"])} == {"T"}
    assert {r.entity.key for r in v.search("target", authorized_lineage_roots=["f", "x", ":", "S"])} == set()
    v.close()


def test_ancestors_resolve_in_the_entrys_own_scope():
    v = SQLiteMemoryVault(":memory:")
    v.put("fx", "G", "scoped source", origin="user", scope="other")
    v.put("fx", "G", "scoped source", origin="user", scope="mine", derived_from=["fx:R"])
    v.put("fx", "C", "scoped child", origin="user", scope="mine", derived_from=["fx:G"])
    keys = {r.entity.key for r in v.search("child", scope="mine", authorized_lineage_roots=["fx:G"])}
    assert keys == set()  # mine's G derives from fx:R, which is not authorized
    keys = {r.entity.key for r in v.search("child", scope="mine", authorized_lineage_roots=["fx:G", "fx:R"])}
    assert keys == {"C"}
    v.close()
