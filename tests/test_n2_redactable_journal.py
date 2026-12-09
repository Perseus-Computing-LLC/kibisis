"""Red-first acceptance tests for N2: Redactable Audit Journal (Format 4 + legacy signed redactions)."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

import kibisis_native
from kibisis.vault import JOURNAL_FORMAT, SQLiteMemoryVault, _event_hash, _head_mac


PASSPHRASE = "n2-test-passphrase-with-plenty-of-entropy-2026"


def _ecdsa_p384_keypair() -> tuple[bytes, bytes]:
    priv = ec.generate_private_key(ec.SECP384R1())
    priv_pem = priv.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    pub_pem = priv.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return priv_pem, pub_pem


def test_new_rows_use_journal_format_4_with_salted_commitments(tmp_path: Path) -> None:
    assert JOURNAL_FORMAT == 4
    assert kibisis_native.JOURNAL_FORMAT == 4

    vault = SQLiteMemoryVault(str(tmp_path / "v4.sqlite"), passphrase=PASSPHRASE)
    try:
        vault.remember(
            "secret_cat",
            "alpha_key",
            "alpha payload content",
            metadata={"ticket": "INC-9001"},
            origin="user",
            author_id="operator-1",
        )
        assert vault.verify_audit_chain() is True

        row = vault._conn.execute(
            "SELECT format, commitment_salt, locator_commitment, value_commitment, meta_commitment, redacted "
            "FROM audit_journal ORDER BY sequence DESC LIMIT 1"
        ).fetchone()
        assert row["format"] == 4
        assert row["redacted"] == 0
        assert isinstance(row["commitment_salt"], str) and len(row["commitment_salt"]) == 64
        assert isinstance(row["locator_commitment"], str) and len(row["locator_commitment"]) == 64
        assert isinstance(row["value_commitment"], str) and len(row["value_commitment"]) == 64
        assert isinstance(row["meta_commitment"], str) and len(row["meta_commitment"]) == 64
    finally:
        vault.close()


def test_tampering_unredacted_format4_cleartext_fails_verification(tmp_path: Path) -> None:
    vault = SQLiteMemoryVault(str(tmp_path / "tamper.sqlite"), passphrase=PASSPHRASE)
    try:
        vault.remember(
            "ops",
            "target_key",
            "original payload",
            metadata={"owner": "alice"},
            origin="user",
            author_id="operator-1",
        )
        assert vault.verify_audit_chain() is True

        # Tamper clear-text key without touching commitments or event_hash.
        vault._conn.execute("UPDATE audit_journal SET key = 'spoofed_key' WHERE sequence = 1")
        vault._conn.commit()
        assert vault.verify_audit_chain() is False
        assert vault.last_chain_error is not None
    finally:
        vault.close()


def test_spill_purge_redacts_format4_journal_and_chain_verifies(tmp_path: Path) -> None:
    db_path = tmp_path / "spill_v4.sqlite"
    cat = "classified_project_cat"
    key = "spilled_entry_unique_key"
    secret_val = "TOPSECRET_PAYLOAD_MARKER_994411"
    meta_marker = "SENSITIVE_META_NOTE_883322"

    vault = SQLiteMemoryVault(str(db_path), passphrase=PASSPHRASE)
    try:
        vault.remember("benign", "keep_me", "harmless configuration fact", origin="user", author_id="operator-1")
        vault.remember(cat, key, secret_val, metadata={"note": meta_marker}, origin="user", author_id="operator-1")
        assert vault.verify_audit_chain() is True

        record = vault.spill_purge(
            incident_id="INC-N2-001",
            author_id="operator-1",
            entries=[(cat, key, "default")],
            origin="user",
        )
        assert record["after_check"]["passed"] is True
        assert record["after_check"]["journal"] == 0
        codes = {item["code"]: item["count"] for item in record["outstanding"]}
        assert codes["journal_names_retained"] == 0

        # Chain still verifies in Python AND in Rust native verifier.
        assert vault.verify_audit_chain() is True

        # Check redacted rows directly in SQL.
        rows = vault._conn.execute(
            "SELECT sequence, action, category, key, value_sha256, metadata_json, "
            "commitment_salt, locator_commitment, value_commitment, meta_commitment, redacted "
            "FROM audit_journal ORDER BY sequence ASC"
        ).fetchall()
        redacted_rows = [r for r in rows if r["redacted"] == 1]
        assert len(redacted_rows) >= 1
        for r in redacted_rows:
            assert r["category"] == ""
            assert r["key"] == ""
            assert r["value_sha256"] == ""
            assert r["metadata_json"] == "{}"
            assert r["commitment_salt"] is None
            assert len(r["locator_commitment"]) == 64
            assert len(r["value_commitment"]) == 64
            assert len(r["meta_commitment"]) == 64

        # Zero occurrences of category, key, secret value, metadata marker, or raw SHA-256 in audit_journal.
        raw_sha = hashlib.sha256(secret_val.encode("utf-8")).hexdigest()
        all_journal_text = json.dumps([dict(r) for r in rows])
        for forbidden in (cat, key, secret_val, meta_marker, raw_sha):
            assert forbidden not in all_journal_text

        # Benign entry remains intact and readable.
        kept = vault.get("benign", "keep_me")
        assert kept is not None and kept.content == "harmless configuration fact"

        # A journal_redaction event recorded the redacted sequences.
        redaction_events = [r for r in rows if r["action"] == "journal_redaction"]
        assert len(redaction_events) == 1
        rmeta = json.loads(redaction_events[0]["metadata_json"])
        assert rmeta["incident_id"] == "INC-N2-001"
        assert set(r["sequence"] for r in redacted_rows).issubset(set(rmeta["redacted_sequences"]))
    finally:
        vault.close()


def test_silent_format4_redaction_without_journal_redaction_event_fails(tmp_path: Path) -> None:
    vault = SQLiteMemoryVault(str(tmp_path / "silent.sqlite"), passphrase=PASSPHRASE)
    try:
        vault.remember("ops", "ephemeral", "some value", origin="user", author_id="operator-1")
        assert vault.verify_audit_chain() is True

        # Wipe fields and mark redacted=1 directly without appending a journal_redaction event.
        vault._conn.execute(
            "UPDATE audit_journal SET category = '', key = '', value_sha256 = '', metadata_json = '{}', "
            "commitment_salt = NULL, redacted = 1 WHERE sequence = 1"
        )
        vault._conn.commit()
        assert vault.verify_audit_chain() is False
        assert "journal_redaction" in (vault.last_chain_error or "")
    finally:
        vault.close()


def test_legacy_format3_rows_verify_and_redact_with_signed_record_and_wrong_key_refusal(tmp_path: Path) -> None:
    priv_pem, pub_pem = _ecdsa_p384_keypair()
    _, wrong_pub_pem = _ecdsa_p384_keypair()

    db_path = tmp_path / "legacy_v3.sqlite"
    vault = SQLiteMemoryVault(str(db_path), passphrase=PASSPHRASE)
    try:
        # Plant a valid Format 3 row directly (simulating a pre-N2 vault) and set floor to 3.
        cat = "legacy_secret_cat"
        key = "legacy_secret_key"
        secret_val = "LEGACY_SPILLED_VALUE_772211"
        vault.remember(cat, key, secret_val, origin="user", author_id="operator-1")

        # Rewrite row 1 into an authentic Format 3 row + valid head + floor 3.
        row1 = vault._conn.execute("SELECT * FROM audit_journal WHERE sequence = 1").fetchone()
        meta_dict = json.loads(row1["metadata_json"])
        v3_hash = _event_hash(
            1, row1["timestamp"], row1["action"], row1["category"], row1["key"],
            row1["scope"], row1["value_sha256"], row1["prev_hash"], row1["author_id"], meta_dict, fmt=3,
        )
        with vault._write_tx() as cur:
            cur.execute(
                "UPDATE audit_journal SET format = 3, event_hash = ?, commitment_salt = NULL, "
                "locator_commitment = NULL, value_commitment = NULL, meta_commitment = NULL, redacted = 0 "
                "WHERE sequence = 1",
                (v3_hash,),
            )
            cur.execute(
                "UPDATE audit_head SET sequence = 1, event_hash = ?, mac = ? WHERE id = 1",
                (v3_hash, _head_mac(vault._signing_key, 1, v3_hash)),
            )
            vault._set_meta(cur, "journal_format_floor", 3)
            vault._write_meta_mac(cur)

        assert vault.verify_audit_chain() is True

        # Now run spill_purge with an ECDSA P-384 redaction signing key.
        record = vault.spill_purge(
            incident_id="INC-N2-LEGACY",
            author_id="operator-1",
            entries=[(cat, key, "default")],
            origin="user",
            redaction_signing_key=priv_pem,
        )
        assert record["after_check"]["passed"] is True
        assert record["after_check"]["journal"] == 0

        # Row 1 is redacted and audit_redactions holds its signed record.
        r1 = vault._conn.execute("SELECT * FROM audit_journal WHERE sequence = 1").fetchone()
        assert r1["format"] == 3 and r1["redacted"] == 1
        assert r1["category"] == "" and r1["key"] == "" and r1["value_sha256"] == "" and r1["metadata_json"] == "{}"

        red = vault._conn.execute("SELECT * FROM audit_redactions WHERE sequence = 1").fetchone()
        assert red is not None
        assert red["original_event_hash"] == v3_hash
        assert red["sig_scheme"] == "ecdsa-p384-sha384"

        # Verifies with right pubkey, REFUSES with wrong pubkey!
        assert vault.verify_audit_chain(redaction_pubkey=pub_pem) is True
        assert vault.verify_audit_chain(redaction_pubkey=wrong_pub_pem) is False

        # Forging HMAC on audit_redactions fails verification even without pubkey.
        vault._conn.execute("UPDATE audit_redactions SET hmac_mac = ? WHERE sequence = 1", ("0" * 64,))
        vault._conn.commit()
        assert vault.verify_audit_chain() is False
    finally:
        vault.close()


def test_non_principal_cannot_redact_journal(tmp_path: Path) -> None:
    vault = SQLiteMemoryVault(str(tmp_path / "perm.sqlite"), passphrase=PASSPHRASE)
    try:
        vault.remember("cat", "k", "val", origin="user", author_id="operator-1")
        with pytest.raises(PermissionError):
            vault.redact_journal_rows(
                incident_id="INC-PERM",
                author_id="agent",
                sequences=[1],
                origin="model",
            )
    finally:
        vault.close()


def test_ed25519_legacy_redaction_cosignature(tmp_path: Path) -> None:
    """Ed25519 co-signing also works for legacy format 1-3 redaction records."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519

    priv = ed25519.Ed25519PrivateKey.generate()
    priv_pem = priv.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    pub_pem = priv.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    wrong_pub_pem = ed25519.Ed25519PrivateKey.generate().public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    db_path = tmp_path / "ed25519_legacy.sqlite"
    vault = SQLiteMemoryVault(str(db_path), passphrase=PASSPHRASE, auto_gate=False)
    try:
        v3_hash = _event_hash(
            1, 1765000100.0, "remember", "legacy_ed", "secret-ed-key", "default",
            "bb" * 32, "0" * 64, "op", {"note": "ed"}, fmt=3,
        )
        vault._conn.execute(
            "INSERT INTO audit_journal (sequence, timestamp, action, category, key, scope, value_sha256, "
            "prev_hash, event_hash, author_id, metadata_json, format) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (1, 1765000100.0, "remember", "legacy_ed", "secret-ed-key", "default",
             "bb" * 32, "0" * 64, v3_hash, "op", '{"note": "ed"}', 3),
        )
        vault._set_meta(vault._conn, "journal_format_floor", 3)
        vault._write_meta_mac(vault._conn)
        vault._write_audit_head(vault._conn, 1, v3_hash)
        vault._conn.commit()
        assert vault.verify_audit_chain() is True

        res = vault.redact_journal_rows(
            incident_id="INC-ED25519",
            author_id="operator-1",
            sequences=[1],
            origin="user",
            redaction_signing_key=priv_pem,
        )
        assert res["legacy_sequences"] == [1]
        red = vault._conn.execute("SELECT sig_scheme FROM audit_redactions WHERE sequence = 1").fetchone()
        assert red["sig_scheme"] == "ed25519"
        assert vault.verify_audit_chain(redaction_pubkey=pub_pem) is True
        assert vault.verify_audit_chain(redaction_pubkey=wrong_pub_pem) is False
    finally:
        vault.close()


def test_rust_and_python_verifiers_agree_on_redacted_format_4_chain(tmp_path: Path, monkeypatch) -> None:
    """Both kibisis_native.verify_chain and Python ChainVerifier agree on valid and tampered redacted Format 4 chains."""
    import time as time_module

    kibisis_native = pytest.importorskip("kibisis_native")
    real_time = time_module.time
    monkeypatch.setattr(time_module, "time", lambda: float(int(real_time())))

    db_path = tmp_path / "rust_py_redacted.sqlite"
    vault = SQLiteMemoryVault(str(db_path), passphrase=PASSPHRASE, auto_gate=False)
    try:
        vault.remember("secret_cat", "secret_key", "sensitive_payload", origin="user", author_id="op")
        vault.remember("public_cat", "public_key", "normal_payload", origin="user", author_id="op")
        vault.redact_journal_rows(incident_id="INC-PARITY", author_id="op", sequences=[1], origin="user")
        assert vault.verify_audit_chain() is True

        rows = [
            {
                "sequence": r["sequence"],
                "timestamp": float(r["timestamp"]),
                "action": r["action"],
                "category": r["category"],
                "key": r["key"],
                "scope": r["scope"],
                "value_sha256": r["value_sha256"],
                "prev_hash": r["prev_hash"],
                "event_hash": r["event_hash"],
                "author_id": r["author_id"],
                "metadata_json": None if not r["metadata_json"] else json.dumps(
                    json.loads(r["metadata_json"]), sort_keys=True, separators=(",", ":"), ensure_ascii=False
                ),
                "format": r["format"],
                "commitment_salt": r["commitment_salt"],
                "locator_commitment": r["locator_commitment"],
                "value_commitment": r["value_commitment"],
                "meta_commitment": r["meta_commitment"],
                "redacted": bool(r["redacted"]),
            }
            for r in vault._conn.execute("SELECT * FROM audit_journal ORDER BY sequence").fetchall()
        ]
        head = dict(vault._conn.execute("SELECT sequence, event_hash, mac FROM audit_head WHERE id = 1").fetchone())
        key = vault._signing_key

        # Valid redacted Format 4 chain passes Rust verifier too!
        assert kibisis_native.verify_chain(rows, head, key, True) is None

        # Leaving commitment_salt on a redacted row fails Rust verifier!
        bad_salt = [dict(r, commitment_salt="aa" * 32) if r["sequence"] == 1 else r for r in rows]
        assert kibisis_native.verify_chain(bad_salt, head, key, True) is not None

        # Redacted row without a covering journal_redaction event fails Rust verifier!
        bad_uncovered = rows[:-1]
        assert kibisis_native.verify_chain(bad_uncovered, None, key, False) is not None
    finally:
        vault.close()


def test_redact_journal_cli_refuses_non_tty(tmp_path: Path, monkeypatch) -> None:
    """python -m kibisis redact-journal enforces principal TTY check."""
    from kibisis import __main__ as cli

    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: False)
    rc = cli.main(["redact-journal", "--db", str(tmp_path / "v.sqlite"), "--incident", "INC-CLI", "--sequence", "1"])
    assert rc == 3
