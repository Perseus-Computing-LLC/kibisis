"""Write the journal format 4 test vectors shared by the Rust and Python suites.

    python3 tests/fixtures/make_journal_format4_vectors.py [tests/fixtures/journal_format4_vectors.json]
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
from typing import Any, Dict, List, Optional

SRC = os.path.join(os.path.dirname(os.path.abspath(__file__)), os.pardir, os.pardir, "src")
sys.path.insert(0, os.path.normpath(SRC))

from kibisis._vault_audit import (  # noqa: E402
    _canonical_metadata_json,
    _event_hash_v4,
    _head_mac,
    _locator_commitment_v4,
    _meta_commitment_v4,
    _redaction_mac_v1,
    _value_commitment_v4,
)

ZERO = "0" * 64
KEY_A = bytes(range(32))
SALT_1 = hashlib.sha256(b"kibisis format4 vector salt 1").hexdigest()
SALT_2 = hashlib.sha256(b"kibisis format4 vector salt 2").hexdigest()
SALT_3 = hashlib.sha256(b"kibisis format4 vector salt 3").hexdigest()
SALT_4 = hashlib.sha256(b"kibisis format4 vector salt 4").hexdigest()


def _row(
    *,
    sequence: int,
    timestamp: float,
    action: str,
    category: str,
    key: str,
    scope: str,
    value_sha256: str,
    prev_hash: str,
    author_id: Optional[str],
    metadata: Dict[str, Any],
    salt_hex: str,
) -> Dict[str, Any]:
    meta_json = _canonical_metadata_json(metadata)
    loc_c = _locator_commitment_v4(salt_hex, scope, category, key)
    val_c = _value_commitment_v4(salt_hex, value_sha256)
    meta_c = _meta_commitment_v4(salt_hex, meta_json)
    ev_hash = _event_hash_v4(
        sequence, timestamp, action, scope, loc_c, val_c, prev_hash, author_id, meta_c
    )
    return {
        "sequence": sequence,
        "timestamp": timestamp,
        "action": action,
        "category": category,
        "key": key,
        "scope": scope,
        "value_sha256": value_sha256,
        "prev_hash": prev_hash,
        "event_hash": ev_hash,
        "author_id": author_id,
        "metadata": metadata,
        "metadata_canonical": meta_json,
        "format": 4,
        "commitment_salt": salt_hex,
        "locator_commitment": loc_c,
        "value_commitment": val_c,
        "meta_commitment": meta_c,
        "redacted": False,
    }


def build() -> Dict[str, Any]:
    # 3-row chain where row 2 is later redacted and covered by row 3 (journal_redaction).
    r1 = _row(
        sequence=1,
        timestamp=1765000001.0,
        action="put",
        category="decision",
        key="k:1",
        scope="default",
        value_sha256=hashlib.sha256(b"alpha").hexdigest(),
        prev_hash=ZERO,
        author_id="operator-1",
        metadata={"origin": "user", "note": "caf\u00e9"},
        salt_hex=SALT_1,
    )
    r2_unredacted = _row(
        sequence=2,
        timestamp=1765000002.0,
        action="put",
        category="secret",
        key="api-token",
        scope="default",
        value_sha256=hashlib.sha256(b"spilled-token").hexdigest(),
        prev_hash=r1["event_hash"],
        author_id="agent-1",
        metadata={"origin": "model"},
        salt_hex=SALT_2,
    )
    r2_redacted = dict(
        r2_unredacted,
        category="",
        key="",
        value_sha256="",
        metadata={},
        metadata_canonical="{}",
        commitment_salt=None,
        redacted=True,
    )
    r3 = _row(
        sequence=3,
        timestamp=1765000003.0,
        action="journal_redaction",
        category="_redaction",
        key="INC-VEC-1",
        scope="_audit",
        value_sha256="",
        prev_hash=r2_unredacted["event_hash"],
        author_id="operator-1",
        metadata={
            "cause": "spill_purge",
            "incident_id": "INC-VEC-1",
            "legacy_sequences": [],
            "redacted_sequences": [2],
        },
        salt_hex=SALT_3,
    )
    r4 = _row(
        sequence=4,
        timestamp=1765000004.0,
        action="put",
        category="note",
        key="after-redaction",
        scope="default",
        value_sha256=hashlib.sha256(b"omega").hexdigest(),
        prev_hash=r3["event_hash"],
        author_id="operator-1",
        metadata={},
        salt_hex=SALT_4,
    )
    head = {
        "sequence": 4,
        "event_hash": r4["event_hash"],
        "mac": _head_mac(KEY_A, 4, r4["event_hash"]),
    }
    legacy_redaction = {
        "signing_key_hex": KEY_A.hex(),
        "sequence": 7,
        "original_format": 3,
        "original_event_hash": "ab" * 32,
        "incident_id": "INC-LEGACY-VEC",
        "author_id": "operator-1",
        "hmac_mac": _redaction_mac_v1(KEY_A, 7, 3, "ab" * 32, "INC-LEGACY-VEC", "operator-1"),
    }
    return {
        "description": "kibisis audit journal format 4 test vectors shared by Rust and Python suites.",
        "journal_format": 4,
        "signing_key_hex": KEY_A.hex(),
        "unredacted_chain": {
            "events": [r1, r2_unredacted, r3, r4],
            "head": head,
        },
        "redacted_chain": {
            "events": [r1, r2_redacted, r3, r4],
            "head": head,
        },
        "legacy_redaction": legacy_redaction,
    }


def main(out: str) -> None:
    data = build()
    with open(out, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
        f.write("\n")
    print(f"wrote format 4 vectors to {out}")


if __name__ == "__main__":
    default = os.path.join(os.path.dirname(os.path.abspath(__file__)), "journal_format4_vectors.json")
    main(sys.argv[1] if len(sys.argv) > 1 else default)
