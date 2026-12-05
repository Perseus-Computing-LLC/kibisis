"""The spill purge evidence record: its JSON Schema and a dependency-free check against it.

The operation itself is :meth:`kibisis.SQLiteMemoryVault.spill_purge`. A record holds counts, keyed
digests, key fingerprints and outcome flags. It has no field for content, entry names or the search
pattern, and ``additionalProperties`` is false at every level, so a record that carries anything else
does not validate.
"""

from __future__ import annotations

import copy
import re
from typing import Any, Dict, List

from ._vault_spill import ARGUS_EVENT_TYPE, EVIDENCE_SCHEMA_ID, LIMITS, serialize_record

__all__ = [
    "ARGUS_EVENT_TYPE",
    "EVIDENCE_SCHEMA_ID",
    "evidence_schema",
    "serialize_record",
    "validate_evidence_record",
]

_HEX64 = "^[0-9a-f]{64}$"
_FINGERPRINT = "^[0-9a-f]{16}$"
_COUNT = {"type": "integer", "minimum": 0}
_NULLABLE_BOOL = {"type": ["boolean", "null"]}

OUTSTANDING_CODES = (
    "journal_names_retained",
    "copies_not_tracked",
    "stores_outside_vault",
    "rekey_not_performed",
    "old_passphrase_held_by_operator",
)

_SCHEMA: Dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "$id": "https://telarch.ai/schemas/kibisis.spill_purge.v1.json",
    "title": "Kibisis spill purge evidence record",
    "type": "object",
    "additionalProperties": False,
    "required": [
        "schema", "record_id", "incident_id", "operator", "started_at", "finished_at", "software", "vault",
        "scopes", "counts", "value_digests", "after_check", "rekey", "outstanding", "limits", "journal",
        "record_mac",
    ],
    "properties": {
        "schema": {"const": EVIDENCE_SCHEMA_ID},
        "record_id": {"type": "string", "pattern": "^[0-9a-f]{32}$"},
        "incident_id": {"type": "string", "pattern": "^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$"},
        "operator": {
            "type": "object",
            "additionalProperties": False,
            "required": ["author_id", "origin_class"],
            "properties": {
                "author_id": {"type": "string", "pattern": "^[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}$"},
                "origin_class": {"const": "principal"},
            },
        },
        "started_at": {"type": "number"},
        "finished_at": {"type": "number"},
        "software": {
            "type": "object",
            "additionalProperties": False,
            "required": ["kibisis", "sqlcipher"],
            "properties": {
                "kibisis": {"type": "string", "pattern": "^[0-9A-Za-z.+-]{1,40}$"},
                "sqlcipher": {"type": ["string", "null"], "pattern": "^[0-9A-Za-z .+-]{1,60}$"},
            },
        },
        "vault": {
            "type": "object",
            "additionalProperties": False,
            "required": ["page_encryption", "digest_scheme", "digest_key_id"],
            "properties": {
                "page_encryption": {"type": "boolean"},
                "digest_scheme": {"enum": ["hmac-sha256", "none"]},
                "digest_key_id": {"type": ["string", "null"], "pattern": _FINGERPRINT},
            },
        },
        "scopes": {"type": "array", "items": {"type": "string"}},
        "counts": {
            "type": "object",
            "additionalProperties": False,
            "required": [
                "values", "entries_deleted", "entries_not_found", "tombstones_written", "vectors_removed",
                "vector_links_removed", "dense_caches",
            ],
            "properties": {
                "values": _COUNT,
                "entries_deleted": _COUNT,
                "entries_not_found": _COUNT,
                "tombstones_written": _COUNT,
                "vectors_removed": _COUNT,
                "vector_links_removed": _COUNT,
                "dense_caches": _COUNT,
            },
        },
        "value_digests": {"type": "array", "items": {"type": "string", "pattern": _HEX64}},
        "after_check": {
            "type": "object",
            "additionalProperties": False,
            "required": [
                "entries", "index", "journal", "other_tables", "vectors", "freelist_count", "wal_bytes",
                "scrub_debt_cleared", "journal_chain_valid", "passed",
            ],
            "properties": {
                "entries": _COUNT,
                "index": _COUNT,
                "journal": _COUNT,
                "other_tables": _COUNT,
                "vectors": _COUNT,
                "freelist_count": _COUNT,
                "wal_bytes": _COUNT,
                "scrub_debt_cleared": {"type": "boolean"},
                "journal_chain_valid": {"type": "boolean"},
                "passed": {"type": "boolean"},
            },
        },
        "rekey": {
            "type": "object",
            "additionalProperties": False,
            "required": [
                "performed", "old_key_fingerprint", "new_key_fingerprint", "old_key_opens", "new_key_opens",
                "passphrase_source", "passphrase_source_updated",
            ],
            "properties": {
                "performed": {"type": "boolean"},
                "old_key_fingerprint": {"type": ["string", "null"], "pattern": _FINGERPRINT},
                "new_key_fingerprint": {"type": ["string", "null"], "pattern": _FINGERPRINT},
                "old_key_opens": _NULLABLE_BOOL,
                "new_key_opens": _NULLABLE_BOOL,
                "passphrase_source": {"enum": ["keyfile", "environment", "caller", None]},
                "passphrase_source_updated": _NULLABLE_BOOL,
            },
        },
        "outstanding": {
            "type": "array",
            "items": {
                "type": "object",
                "additionalProperties": False,
                "required": ["code", "count"],
                "properties": {
                    "code": {"enum": list(OUTSTANDING_CODES)},
                    "count": {"type": ["integer", "null"], "minimum": 0},
                },
            },
        },
        "limits": {"type": "array", "items": {"enum": list(LIMITS)}},
        "journal": {
            "type": "object",
            "additionalProperties": False,
            "required": ["sequence", "event_hash"],
            "properties": {
                "sequence": {"type": "integer", "minimum": 1},
                "event_hash": {"type": "string", "pattern": _HEX64},
            },
        },
        "record_mac": {
            "type": ["object", "null"],
            "additionalProperties": False,
            "required": ["alg", "key_id", "value"],
            "properties": {
                "alg": {"const": "hmac-sha256"},
                "key_id": {"type": ["string", "null"], "pattern": _FINGERPRINT},
                "value": {"type": "string", "pattern": _HEX64},
            },
        },
    },
}


def evidence_schema() -> Dict[str, Any]:
    """The JSON Schema (draft 2020-12) of a spill purge evidence record, as a fresh dict."""
    return copy.deepcopy(_SCHEMA)


def _type_ok(value: Any, name: str) -> bool:
    if name == "null":
        return value is None
    if name == "boolean":
        return isinstance(value, bool)
    if name == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if name == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if name == "string":
        return isinstance(value, str)
    if name == "array":
        return isinstance(value, list)
    if name == "object":
        return isinstance(value, dict)
    return False


def _check(value: Any, schema: Dict[str, Any], where: str, problems: List[str]) -> None:
    if "const" in schema and value != schema["const"]:
        problems.append(f"{where}: not the expected constant")
        return
    if "enum" in schema and not any(value == option and type(value) is type(option) for option in schema["enum"]):
        problems.append(f"{where}: not one of the allowed values")
        return
    if "type" in schema:
        names = schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
        if not any(_type_ok(value, name) for name in names):
            problems.append(f"{where}: wrong type")
            return
    if isinstance(value, str) and "pattern" in schema and not re.search(schema["pattern"], value):
        problems.append(f"{where}: does not match its pattern")
    if isinstance(value, (int, float)) and not isinstance(value, bool) and "minimum" in schema:
        if value < schema["minimum"]:
            problems.append(f"{where}: below the minimum")
    if isinstance(value, list) and "items" in schema:
        for index, item in enumerate(value):
            _check(item, schema["items"], f"{where}[{index}]", problems)
    if isinstance(value, dict):
        properties = schema.get("properties", {})
        for name in schema.get("required", []):
            if name not in value:
                problems.append(f"{where}: missing '{name}'")
        for name, item in value.items():
            if name in properties:
                _check(item, properties[name], f"{where}.{name}", problems)
            elif schema.get("additionalProperties") is False:
                # The name of an unexpected field is not echoed: it is where content could hide.
                problems.append(f"{where}: has a field the schema does not allow")


def validate_evidence_record(record: Any) -> List[str]:
    """Problems found checking ``record`` against the schema; an empty list means it validates.

    Covers the keywords the schema uses (type, const, enum, pattern, minimum, required, properties,
    additionalProperties, items), so no JSON Schema library is needed to check a record.
    """
    problems: List[str] = []
    _check(record, _SCHEMA, "record", problems)
    return problems
