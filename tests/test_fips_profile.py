"""The opt-in FIPS requirement (``require_fips=True`` / ``KIBISIS_REQUIRE_FIPS``).

CI machines and developer machines have no OpenSSL FIPS provider, so the tests that go past the
process check replace :func:`kibisis.fips.failures` with one that reports no failure. What they
show is which code runs once the check passes: the salt source, the sealing call, the key
derivation and the refusals. They do not show that an OpenSSL FIPS provider accepts those calls;
that is checked on a host in FIPS mode.

Where the installed ``kibisis_native`` was built without its ``fips`` feature it has no sealing
function, and a stand-in with the same signature is used so the routing can still be checked. The
tests marked ``needs_openssl_native`` run the real one and are skipped otherwise.
"""

import base64
import hashlib
import json
import os
import sqlite3

import kibisis_native
import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import kibisis.vault as vault_module
from kibisis import SQLiteMemoryVault, fips, keys
from kibisis._vault_crypto import VaultIntegrityError
from kibisis._vault_spill import unwrap_keys, wrap_keys
from kibisis.crypto import AESGCMCryptoEnvelopeProvider, derive_vault_keys

PASS = "fips profile passphrase (test only)"
NATIVE_IS_OPENSSL = hasattr(kibisis_native, "aes256_gcm_seal_generated_iv")
needs_openssl_native = pytest.mark.skipif(
    not NATIVE_IS_OPENSSL, reason="kibisis_native was built without its fips feature"
)


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    monkeypatch.delenv(fips.REQUIRE_FIPS_ENV, raising=False)


@pytest.fixture
def plain_file(monkeypatch):
    """A vault without SQLCipher: entry content sealed by the envelope provider in a plain SQLite file."""
    monkeypatch.setattr(vault_module, "sqlcipher3", sqlite3)
    monkeypatch.setattr(vault_module, "_sqlcipher_available", lambda: False)
    monkeypatch.setenv("KIBISIS_ALLOW_PLAINTEXT", "1")


@pytest.fixture
def fips_host(monkeypatch):
    """Make the process check pass and count what the FIPS path calls."""
    calls = {"random_bytes": [], "seal": 0, "ivs": []}
    monkeypatch.setattr(fips, "failures", lambda: [])

    real_random = fips.random_bytes

    def random_bytes(length):
        calls["random_bytes"].append(length)
        return real_random(length)

    def stand_in(key, plaintext, aad=None):
        iv = real_random(12)
        sealed = AESGCM(bytes(key)).encrypt(iv, bytes(plaintext), aad)
        return iv, sealed[:-16], sealed[-16:]

    real_seal = fips.seal if NATIVE_IS_OPENSSL else stand_in

    def seal(key, plaintext, aad=None):
        calls["seal"] += 1
        iv, ciphertext, tag = real_seal(key, plaintext, aad)
        calls["ivs"].append(iv)
        return iv, ciphertext, tag

    monkeypatch.setattr(fips, "random_bytes", random_bytes)
    monkeypatch.setattr(fips, "seal", seal)
    return calls


def _meta(path, key):
    conn = sqlite3.connect(str(path))
    try:
        row = conn.execute("SELECT value FROM vault_meta WHERE key = ?", (key,)).fetchone()
    finally:
        conn.close()
    return None if row is None else bytes(row[0])


# ---------------------------------------------------------------------------------------------
# Asking for it


@pytest.mark.parametrize("value,expected", [
    (None, False), ("", False), ("0", False), ("false", False), ("No", False), (" off ", False),
    ("1", True), ("true", True), ("yes", True), ("on", True), ("enabled", True), ("2", True),
])
def test_the_environment_variable_turns_the_requirement_on_for_any_value_that_is_not_an_off_word(
    monkeypatch, value, expected
):
    if value is not None:
        monkeypatch.setenv(fips.REQUIRE_FIPS_ENV, value)
    assert fips.required() is expected


def test_an_explicit_flag_wins_over_the_environment(monkeypatch):
    monkeypatch.setenv(fips.REQUIRE_FIPS_ENV, "1")
    assert fips.required(False) is False
    monkeypatch.delenv(fips.REQUIRE_FIPS_ENV)
    assert fips.required(True) is True


def test_nothing_is_checked_and_nothing_changes_when_it_is_not_asked_for(tmp_path, plain_file, monkeypatch):
    def boom(*_a, **_k):
        raise AssertionError("the FIPS path ran without being asked for")

    for name in ("failures", "check", "check_passphrase", "random_bytes", "seal"):
        monkeypatch.setattr(fips, name, boom)
    path = tmp_path / "v.sqlite"
    v = SQLiteMemoryVault(str(path), passphrase=PASS, auto_gate=False)
    v.remember("decision", "a", "value of A", origin="user")
    assert v.get("decision", "a").content == "value of A"
    v.close()
    assert _meta(path, fips.SUBKEY_KDF_META) is None
    assert len(keys._new_key()) == 43


# ---------------------------------------------------------------------------------------------
# The process check


def test_status_reports_without_judging():
    status = fips.status()
    assert set(status) == {
        "required", "hashlib_fips_mode", "cryptography_fips", "openssl_version", "native", "generated_iv_seal",
    }
    assert status["required"] is False
    assert status["native"]["backend"] in ("rust", "openssl")
    assert status["generated_iv_seal"] is NATIVE_IS_OPENSSL
    assert status["native"]["backend"] == kibisis_native.crypto_backend()["backend"]


def _process(monkeypatch, *, hashlib_mode=1, cryptography=True, native=None):
    monkeypatch.setattr(fips, "_hashlib_fips_mode", lambda: hashlib_mode)
    monkeypatch.setattr(fips, "_cryptography_fips", lambda: cryptography)
    report = {"backend": "openssl", "openssl_version": "OpenSSL 3.x", "fips_enabled": True,
              "sha256_provider": "fips", "fips_provider_active": True}
    report.update(native or {})
    monkeypatch.setattr(fips, "_native_report", lambda: report)


def test_a_process_where_all_three_report_fips_passes(monkeypatch):
    _process(monkeypatch)
    assert fips.failures() == []
    fips.check()


@pytest.mark.parametrize("kwargs,fragment", [
    ({"hashlib_mode": 0}, "hashlib does not report FIPS mode"),
    ({"hashlib_mode": None}, "unavailable"),
    ({"cryptography": False}, "cryptography package's OpenSSL backend is not in FIPS mode"),
    ({"cryptography": None}, "cryptography package is not installed"),
    ({"native": {"backend": "rust"}}, "computes SHA-256 and HMAC in Rust"),
    ({"native": {"fips_provider_active": False, "sha256_provider": "default"}}, "provider for SHA-256: default"),
])
def test_each_part_that_does_not_report_fips_fails_the_check_by_name(monkeypatch, kwargs, fragment):
    _process(monkeypatch, **kwargs)
    reasons = fips.failures()
    assert len(reasons) == 1 and fragment in reasons[0]
    with pytest.raises(fips.FipsRequiredError, match="FIPS is required, but"):
        fips.check()


def test_a_native_extension_from_before_the_report_counts_as_rust(monkeypatch):
    monkeypatch.delattr(kibisis_native, "crypto_backend")
    assert fips._native_report()["backend"] == "rust"
    assert fips._native_report()["fips_provider_active"] is False


def test_this_machine_has_no_fips_provider_so_a_required_vault_is_refused_before_the_file_exists(tmp_path):
    """Not stubbed: the real check, on a machine that is not in FIPS mode."""
    if fips.failures() == []:
        pytest.skip("this process is in FIPS mode")
    path = tmp_path / "v.sqlite"
    with pytest.raises(fips.FipsRequiredError):
        SQLiteMemoryVault(str(path), passphrase=PASS, auto_gate=False, require_fips=True)
    assert not path.exists()


def test_the_environment_variable_alone_refuses_the_vault_too(tmp_path, monkeypatch):
    if fips.failures() == []:
        pytest.skip("this process is in FIPS mode")
    monkeypatch.setenv(fips.REQUIRE_FIPS_ENV, "1")
    path = tmp_path / "v.sqlite"
    with pytest.raises(fips.FipsRequiredError):
        SQLiteMemoryVault(str(path), passphrase=PASS, auto_gate=False)
    assert not path.exists()
    SQLiteMemoryVault(str(tmp_path / "w.sqlite"), passphrase=PASS, auto_gate=False, require_fips=False).close()


def test_the_other_entry_points_run_the_check_as_well(monkeypatch):
    if fips.failures() == []:
        pytest.skip("this process is in FIPS mode")
    salt = b"s" * 16
    with pytest.raises(fips.FipsRequiredError):
        AESGCMCryptoEnvelopeProvider(require_fips=True)
    with pytest.raises(fips.FipsRequiredError):
        derive_vault_keys(PASS, salt, scheme=fips.SUBKEY_PBKDF2_SEGMENTS, require_fips=True)
    with pytest.raises(fips.FipsRequiredError):
        unwrap_keys(PASS, salt, "{}", require_fips=True)
    monkeypatch.setenv(fips.REQUIRE_FIPS_ENV, "1")
    with pytest.raises(fips.FipsRequiredError):
        AESGCMCryptoEnvelopeProvider()


# ---------------------------------------------------------------------------------------------
# Passphrase, salt and IV


def test_a_passphrase_under_eight_characters_never_reaches_pbkdf2(fips_host):
    with pytest.raises(fips.FipsRequiredError, match="at least 8 characters"):
        fips.check_passphrase("1234567")
    fips.check_passphrase("12345678")
    provider = AESGCMCryptoEnvelopeProvider(require_fips=True)
    with pytest.raises(fips.FipsRequiredError, match="at least 8 characters"):
        provider.encrypt(b"x", "short")
    with pytest.raises(fips.FipsRequiredError, match="at least 8 characters"):
        derive_vault_keys("short", b"s" * 16, scheme=fips.SUBKEY_PBKDF2_SEGMENTS, require_fips=True)
    with pytest.raises(fips.FipsRequiredError, match="at least 8 characters"):
        unwrap_keys("short", b"s" * 16, "{}", require_fips=True)
    # Without the requirement a short passphrase is this provider's caller's business, as before.
    AESGCMCryptoEnvelopeProvider(require_fips=False).encrypt(b"x", "short")


def test_random_bytes_come_from_the_openssl_generator():
    a, b = fips.random_bytes(32), fips.random_bytes(32)
    assert len(a) == 32 and len(b) == 32 and a != b


def test_a_required_envelope_takes_its_salt_from_openssl_and_its_iv_from_the_sealing_call(fips_host, monkeypatch):
    def no_urandom(_n):
        raise AssertionError("os.urandom was used with FIPS required")

    provider = AESGCMCryptoEnvelopeProvider(require_fips=True)
    monkeypatch.setattr("kibisis.crypto.os.urandom", no_urandom)
    envelope = provider.encrypt(b"plaintext", PASS, aad=b"bound")
    assert fips_host["random_bytes"] == [AESGCMCryptoEnvelopeProvider.SALT_LENGTH]
    assert fips_host["seal"] == 1
    assert base64.b64decode(envelope.nonce_b64) == fips_host["ivs"][0]
    assert len(fips_host["ivs"][0]) == 12
    # Same envelope fields as an envelope sealed without the requirement, and it opens either way.
    plain = AESGCMCryptoEnvelopeProvider(require_fips=False)
    monkeypatch.undo()
    assert set(envelope.model_dump()) == set(plain.encrypt(b"plaintext", PASS).model_dump())
    assert plain.decrypt(envelope, PASS, aad=b"bound") == b"plaintext"
    with pytest.raises(Exception):
        plain.decrypt(envelope, PASS, aad=b"other")


def test_a_key_wrap_sealed_with_the_requirement_opens_with_and_without_it(fips_host):
    salt = fips.random_bytes(16)
    four = [bytes([i]) * 32 for i in range(1, 5)]
    seals = fips_host["seal"]
    blob = wrap_keys(PASS, salt, four, require_fips=True)
    assert fips_host["seal"] == seals + 1
    assert base64.b64decode(json.loads(blob)["nonce"]) == fips_host["ivs"][-1]
    assert list(unwrap_keys(PASS, salt, blob, require_fips=True)) == four
    assert list(unwrap_keys(PASS, salt, blob, require_fips=False)) == four
    assert unwrap_keys(PASS + "x", salt, blob, require_fips=True) is None
    seals = fips_host["seal"]
    plain_blob = wrap_keys(PASS, salt, four, require_fips=False)
    assert fips_host["seal"] == seals
    assert list(unwrap_keys(PASS, salt, plain_blob, require_fips=True)) == four


def test_new_key_files_and_member_tokens_use_the_openssl_generator_when_required(fips_host, monkeypatch):
    from kibisis.mcp_http import new_token

    monkeypatch.setenv(fips.REQUIRE_FIPS_ENV, "1")
    key, token = keys._new_key(), new_token()
    assert fips_host["random_bytes"] == [32, 32]
    for text in (key, token):
        assert len(text) == 43 and len(base64.urlsafe_b64decode(text + "=")) == 32
    assert key != token
    monkeypatch.delenv(fips.REQUIRE_FIPS_ENV)
    assert len(keys._new_key()) == 43 and len(new_token()) == 43
    assert fips_host["random_bytes"] == [32, 32]


@needs_openssl_native
def test_the_openssl_sealing_function_generates_a_fresh_iv_each_time_and_cryptography_opens_the_result():
    key = os.urandom(32)
    ivs = set()
    for i in range(64):
        message = b"message %d" % i
        iv, ciphertext, tag = fips.seal(key, message, b"aad")
        assert len(iv) == 12 and len(tag) == 16 and len(ciphertext) == len(message)
        assert AESGCM(key).decrypt(iv, ciphertext + tag, b"aad") == message
        ivs.add(iv)
    assert len(ivs) == 64
    iv, ciphertext, tag = fips.seal(key, b"", None)
    assert ciphertext == b"" and AESGCM(key).decrypt(iv, tag, None) == b""
    with pytest.raises(ValueError):
        kibisis_native.aes256_gcm_seal_generated_iv(b"short key", b"x")


def test_sealing_is_refused_by_name_when_the_extension_cannot_generate_the_iv(monkeypatch):
    monkeypatch.delattr(kibisis_native, "aes256_gcm_seal_generated_iv", raising=False)
    with pytest.raises(fips.FipsRequiredError, match="built with its fips feature"):
        fips.seal(b"k" * 32, b"x")


# ---------------------------------------------------------------------------------------------
# Key derivation


def test_the_segment_derivation_is_one_pbkdf2_run_cut_in_three():
    salt = bytes(range(16))
    expected = hashlib.pbkdf2_hmac(
        "sha256", PASS.encode("utf-8"), salt + b"/kibisis-integrity-v3-segments",
        AESGCMCryptoEnvelopeProvider.ITERATIONS, dklen=96,
    )
    signing, digest, term = derive_vault_keys(PASS, salt, scheme=fips.SUBKEY_PBKDF2_SEGMENTS, require_fips=False)
    assert (signing, digest, term) == (expected[:32], expected[32:64], expected[64:])
    assert len({signing, digest, term}) == 3


def test_the_two_derivations_give_unrelated_keys_and_the_default_one_is_unchanged():
    salt = bytes(range(16))
    default = derive_vault_keys(PASS, salt, require_fips=False)
    assert default == derive_vault_keys(PASS, salt, scheme=fips.SUBKEY_HKDF, require_fips=False)
    segments = derive_vault_keys(PASS, salt, scheme=fips.SUBKEY_PBKDF2_SEGMENTS, require_fips=False)
    assert not set(default) & set(segments)
    with pytest.raises(ValueError, match="Unknown vault key derivation"):
        derive_vault_keys(PASS, salt, scheme="something-else", require_fips=False)


def test_the_hkdf_derivation_is_refused_when_fips_is_required(fips_host):
    with pytest.raises(fips.FipsRequiredError, match="HKDF-Expand"):
        derive_vault_keys(PASS, b"s" * 16, require_fips=True)


# ---------------------------------------------------------------------------------------------
# The vault


def _make(path, **kwargs):
    v = SQLiteMemoryVault(str(path), passphrase=PASS, auto_gate=False, **kwargs)
    v.remember("decision", "a", "value of A", origin="user")
    return v


def test_a_vault_created_with_fips_required_records_its_derivation_and_seals_through_the_fips_path(
    tmp_path, plain_file, fips_host
):
    path = tmp_path / "v.sqlite"
    v = _make(path, require_fips=True)
    assert v.get("decision", "a").content == "value of A"
    v.close()
    assert _meta(path, fips.SUBKEY_KDF_META) == fips.SUBKEY_PBKDF2_SEGMENTS.encode("ascii")
    assert fips_host["random_bytes"][0] == 16  # the vault salt
    assert fips_host["seal"] >= 1
    stored = [base64.b64decode(json.loads(row[0])["nonce_b64"]) for row in _rows(path)]
    assert stored and all(iv in fips_host["ivs"] for iv in stored)


def _rows(path):
    conn = sqlite3.connect(str(path))
    try:
        return [r for r in conn.execute("SELECT encrypted_envelope_json FROM entities") if r[0]]
    finally:
        conn.close()


def test_it_reopens_with_the_requirement_and_without_it(tmp_path, plain_file, fips_host):
    path = tmp_path / "v.sqlite"
    _make(path, require_fips=True).close()
    for kwargs in ({"require_fips": True}, {"require_fips": False}, {}):
        v = SQLiteMemoryVault(str(path), passphrase=PASS, auto_gate=False, **kwargs)
        assert v.get("decision", "a").content == "value of A"
        v.remember("decision", "b", "value of B", origin="user")
        assert v.get("decision", "b").content == "value of B"
        v.close()
    with pytest.raises(ValueError):
        SQLiteMemoryVault(str(path), passphrase=PASS + " wrong", auto_gate=False, require_fips=True)


def test_a_vault_created_without_the_requirement_is_refused_and_left_untouched(tmp_path, plain_file, fips_host):
    path = tmp_path / "v.sqlite"
    _make(path).close()
    before = path.read_bytes()
    with pytest.raises(fips.FipsRequiredError, match="was not created with FIPS required"):
        SQLiteMemoryVault(str(path), passphrase=PASS, auto_gate=False, require_fips=True)
    assert path.read_bytes() == before
    v = SQLiteMemoryVault(str(path), passphrase=PASS, auto_gate=False)
    assert v.get("decision", "a").content == "value of A"
    v.close()


def _migrate_events(v):
    return v._conn.execute("SELECT count(*) FROM audit_journal WHERE action = 'migrate'").fetchone()[0]


@pytest.mark.parametrize("how", ["argument", "environment"])
def test_a_new_vault_created_with_the_requirement_is_not_recorded_as_adopted(
    tmp_path, file_kind, fips_host, monkeypatch, how
):
    """The first open writes the key derivation record with the salt. That record is the open's own:
    the journal of a new vault has no ``migrate`` event and ``integrity_upgrade`` is None, with the
    requirement as without it."""
    path = tmp_path / "v.sqlite"
    if how == "environment":
        monkeypatch.setenv(fips.REQUIRE_FIPS_ENV, "1")
        kwargs = {}
    else:
        kwargs = {"require_fips": True}
    v = SQLiteMemoryVault(str(path), passphrase=PASS, auto_gate=False, **kwargs)
    try:
        assert v._require_fips is True
        assert v.integrity_upgrade is None
        assert v._conn.execute("SELECT count(*) FROM audit_journal").fetchone()[0] == 0
        v.remember("decision", "a", "value of A", origin="user")
        assert _migrate_events(v) == 0
        assert v.verify_audit_chain() is True
    finally:
        v.close()
    v = SQLiteMemoryVault(str(path), passphrase=PASS, auto_gate=False, **kwargs)
    try:
        assert v.integrity_upgrade is None
        assert _migrate_events(v) == 0
        assert v.get("decision", "a").content == "value of A"
    finally:
        v.close()
    control = SQLiteMemoryVault(str(tmp_path / "control.sqlite"), passphrase=PASS, auto_gate=False, require_fips=False)
    try:
        assert control.integrity_upgrade is None and _migrate_events(control) == 0
    finally:
        control.close()


def _keyless_file_with_a_pinned_quorum(path, extra=()):
    """No salt, no entries, no journal, and a ``vault_meta`` record a first keyed open does not write."""
    SQLiteMemoryVault(str(path), auto_gate=False, allow_plaintext=True, require_fips=False).close()
    conn = sqlite3.connect(str(path))
    conn.execute("DELETE FROM audit_journal")
    conn.execute("DELETE FROM vault_meta")
    conn.execute("INSERT INTO vault_meta (key, value) VALUES ('verification_quorum', '3')")
    for key, value in extra:
        conn.execute("INSERT INTO vault_meta (key, value) VALUES (?, ?)", (key, value))
    conn.commit()
    conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    conn.close()


def test_a_keyless_file_adopted_with_the_requirement_names_what_the_file_held_and_not_the_derivation_record(
    tmp_path, plain_file, fips_host
):
    """The ``migrate`` event of an adopted keyless file still names the records the file carried. The
    key derivation record this open wrote is not one of them."""
    path = tmp_path / "v.sqlite"
    _keyless_file_with_a_pinned_quorum(path)
    with pytest.raises(VaultIntegrityError, match="vault_meta records \\(verification_quorum\\)"):
        SQLiteMemoryVault(str(path), passphrase=PASS, auto_gate=False, require_fips=True)
    v = SQLiteMemoryVault(str(path), passphrase=PASS, auto_gate=False, require_fips=True, adopt_keyless=True)
    try:
        assert v.integrity_upgrade["empty_keyless_file"] is True
        assert v.integrity_upgrade["vault_meta_keys_adopted"] == ["verification_quorum"]
        rows = v._conn.execute("SELECT metadata_json FROM audit_journal WHERE action = 'migrate'").fetchall()
        assert len(rows) == 1
        assert json.loads(rows[0][0])["vault_meta_keys_adopted"] == ["verification_quorum"]
        assert v.verify_audit_chain() is True
    finally:
        v.close()
    assert _meta(path, fips.SUBKEY_KDF_META) == fips.SUBKEY_PBKDF2_SEGMENTS.encode("ascii")


@pytest.mark.parametrize("adopt", [False, True])
def test_a_file_with_no_salt_that_carries_a_derivation_record_is_still_refused(tmp_path, plain_file, fips_host, adopt):
    """Only the record this open wrote is left out. One found in a file with no salt is what it
    always was, a keyed vault whose salt was removed: refused, with or without the opt-in, unchanged."""
    path = tmp_path / "v.sqlite"
    _keyless_file_with_a_pinned_quorum(
        path, extra=[(fips.SUBKEY_KDF_META, fips.SUBKEY_PBKDF2_SEGMENTS.encode("ascii"))]
    )
    before = path.read_bytes()
    for required in (True, False):
        with pytest.raises(VaultIntegrityError, match="subkey_kdf but vault_meta holds no kdf_salt"):
            SQLiteMemoryVault(
                str(path), passphrase=PASS, auto_gate=False, require_fips=required, adopt_keyless=adopt
            )
        assert path.read_bytes() == before


def _keyless_file_with_a_null_derivation_record(path, with_quorum):
    """No salt, no entries, no journal, and a ``subkey_kdf`` row whose value is NULL, in a
    ``vault_meta`` table recreated without its NOT NULL constraint. Only a file writer makes this."""
    SQLiteMemoryVault(str(path), auto_gate=False, allow_plaintext=True, require_fips=False).close()
    conn = sqlite3.connect(str(path))
    conn.execute("DELETE FROM audit_journal")
    conn.execute("DROP TABLE vault_meta")
    conn.execute("CREATE TABLE vault_meta (key TEXT PRIMARY KEY, value BLOB)")
    conn.execute("INSERT INTO vault_meta (key, value) VALUES (?, NULL)", (fips.SUBKEY_KDF_META,))
    if with_quorum:
        conn.execute("INSERT INTO vault_meta (key, value) VALUES ('verification_quorum', '3')")
    conn.commit()
    conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    conn.close()


@pytest.mark.parametrize("with_quorum", [False, True])
def test_a_derivation_record_row_the_file_held_with_no_value_stays_in_what_was_adopted(
    tmp_path, plain_file, fips_host, with_quorum
):
    """The refusal of a derivation record in a file with no salt reads a row whose value is NULL as
    absent, so such a file reaches the write. The row was the file's: this open replacing its value
    does not make it this open's own, and the ``migrate`` event still names it."""
    path = tmp_path / "v.sqlite"
    _keyless_file_with_a_null_derivation_record(path, with_quorum)
    before = path.read_bytes()
    with pytest.raises(VaultIntegrityError, match="holds vault_meta records \\(.*subkey_kdf"):
        SQLiteMemoryVault(str(path), passphrase=PASS, auto_gate=False, require_fips=True)
    assert path.read_bytes() == before
    expected = sorted([fips.SUBKEY_KDF_META] + (["verification_quorum"] if with_quorum else []))
    v = SQLiteMemoryVault(str(path), passphrase=PASS, auto_gate=False, require_fips=True, adopt_keyless=True)
    try:
        assert v.integrity_upgrade is not None
        assert sorted(v.integrity_upgrade["vault_meta_keys_adopted"]) == expected
        rows = v._conn.execute("SELECT metadata_json FROM audit_journal WHERE action = 'migrate'").fetchall()
        assert len(rows) == 1
        assert sorted(json.loads(rows[0][0])["vault_meta_keys_adopted"]) == expected
        assert v.verify_audit_chain() is True
    finally:
        v.close()
    assert _meta(path, fips.SUBKEY_KDF_META) == fips.SUBKEY_PBKDF2_SEGMENTS.encode("ascii")


def test_its_entries_move_into_a_required_vault_by_snapshot(tmp_path, plain_file, fips_host):
    old = _make(tmp_path / "old.sqlite")
    snapshot = old.export_snapshot()
    old.close()
    new = SQLiteMemoryVault(str(tmp_path / "new.sqlite"), passphrase=PASS, auto_gate=False, require_fips=True)
    assert new.import_snapshot(snapshot, origin="user") == 1
    assert new.get("decision", "a").content == "value of A"
    new.close()
    assert _meta(tmp_path / "new.sqlite", fips.SUBKEY_KDF_META) == fips.SUBKEY_PBKDF2_SEGMENTS.encode("ascii")


def test_removing_or_changing_the_derivation_record_does_not_open_the_vault(tmp_path, plain_file, fips_host):
    path = tmp_path / "v.sqlite"
    _make(path, require_fips=True).close()

    def edit(sql, *args):
        conn = sqlite3.connect(str(path))
        conn.execute(sql, args)
        conn.commit()
        conn.close()

    edit("DELETE FROM vault_meta WHERE key = ?", fips.SUBKEY_KDF_META)
    for kwargs in ({"require_fips": True}, {"require_fips": False}):
        with pytest.raises((fips.FipsRequiredError, VaultIntegrityError, ValueError, PermissionError)):
            SQLiteMemoryVault(str(path), passphrase=PASS, auto_gate=False, **kwargs)
    edit("INSERT INTO vault_meta (key, value) VALUES (?, ?)", fips.SUBKEY_KDF_META, b"hkdf-expand-v2")
    for kwargs in ({"require_fips": True}, {"require_fips": False}):
        with pytest.raises((ValueError, PermissionError)):
            SQLiteMemoryVault(str(path), passphrase=PASS, auto_gate=False, **kwargs)
    edit("UPDATE vault_meta SET value = ? WHERE key = ?", fips.SUBKEY_PBKDF2_SEGMENTS.encode("ascii"),
         fips.SUBKEY_KDF_META)
    v = SQLiteMemoryVault(str(path), passphrase=PASS, auto_gate=False, require_fips=True)
    assert v.get("decision", "a").content == "value of A"
    v.close()


def test_a_caller_supplied_provider_is_accepted_only_when_it_was_built_with_the_requirement(
    tmp_path, plain_file, fips_host
):
    with pytest.raises(fips.FipsRequiredError, match="caller-supplied crypto provider"):
        SQLiteMemoryVault(str(tmp_path / "a.sqlite"), passphrase=PASS, auto_gate=False, require_fips=True,
                          crypto_provider=AESGCMCryptoEnvelopeProvider(require_fips=False))
    assert not (tmp_path / "a.sqlite").exists()

    class Other:
        def encrypt(self, plaintext, passphrase, aad=None):
            raise AssertionError

        def decrypt(self, envelope, passphrase, aad=None):
            raise AssertionError

    with pytest.raises(fips.FipsRequiredError, match="caller-supplied crypto provider"):
        SQLiteMemoryVault(str(tmp_path / "b.sqlite"), passphrase=PASS, auto_gate=False, require_fips=True,
                          crypto_provider=Other())


def test_with_sqlcipher_a_required_vault_survives_a_rekey(tmp_path, fips_host):
    pytest.importorskip("sqlcipher3")
    if not vault_module._sqlcipher_available():
        pytest.skip("sqlcipher3 is not usable here")
    path = tmp_path / "v.sqlite"
    new_pass = "second fips profile passphrase (test only)"
    v = _make(path, require_fips=True)
    v.rekey(new_pass, author_id="operator-1", origin="user")
    v.close()
    v = SQLiteMemoryVault(str(path), passphrase=new_pass, auto_gate=False, require_fips=True)
    assert v.get("decision", "a").content == "value of A"
    v.close()
    with pytest.raises(ValueError):
        SQLiteMemoryVault(str(path), passphrase=PASS, auto_gate=False, require_fips=True)


def test_with_sqlcipher_a_rekeyed_vault_from_before_is_still_refused(tmp_path, fips_host):
    pytest.importorskip("sqlcipher3")
    if not vault_module._sqlcipher_available():
        pytest.skip("sqlcipher3 is not usable here")
    path = tmp_path / "v.sqlite"
    new_pass = "second fips profile passphrase (test only)"
    v = _make(path)
    v.rekey(new_pass, author_id="operator-1", origin="user")
    v.close()
    with pytest.raises(fips.FipsRequiredError, match="was not created with FIPS required"):
        SQLiteMemoryVault(str(path), passphrase=new_pass, auto_gate=False, require_fips=True)
    v = SQLiteMemoryVault(str(path), passphrase=new_pass, auto_gate=False)
    assert v.get("decision", "a").content == "value of A"
    v.close()


# ---------------------------------------------------------------------------------------------
# Found in review


def _drop_index(path, passphrase=None):
    """Make ``path`` look like a file from before ``idx_entities_supersedes`` existed. Returns a
    function that counts the index in the file."""
    module = sqlite3
    if passphrase is not None:
        import sqlcipher3 as module

    def connect():
        conn = module.connect(str(path))
        if passphrase is not None:
            conn.execute("PRAGMA key = '%s'" % passphrase.replace("'", "''"))
        return conn

    conn = connect()
    conn.execute("DROP INDEX idx_entities_supersedes")
    conn.commit()
    conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    conn.close()

    def index_there():
        conn = connect()
        try:
            return conn.execute(
                "SELECT count(*) FROM sqlite_master WHERE name = 'idx_entities_supersedes'"
            ).fetchone()[0]
        finally:
            conn.close()

    return index_there


def test_a_refused_vault_with_an_older_schema_is_not_brought_up_to_this_one(tmp_path, plain_file, fips_host):
    """The refusal comes before the schema changes an open makes to an older file."""
    path = tmp_path / "older.sqlite"
    _make(path).close()
    index_there = _drop_index(path)
    before = path.read_bytes()
    assert index_there() == 0
    with pytest.raises(fips.FipsRequiredError, match="was not created with FIPS required"):
        SQLiteMemoryVault(str(path), passphrase=PASS, auto_gate=False, require_fips=True)
    assert index_there() == 0
    assert path.read_bytes() == before
    # Control: without the requirement the same open does add the index, so the check above
    # would have seen a schema change made by the refused open.
    SQLiteMemoryVault(str(path), passphrase=PASS, auto_gate=False).close()
    assert index_there() == 1


def test_with_sqlcipher_a_refused_vault_with_an_older_schema_is_not_brought_up_to_this_one(tmp_path, fips_host):
    pytest.importorskip("sqlcipher3")
    if not vault_module._sqlcipher_available():
        pytest.skip("sqlcipher3 is not usable here")
    path = tmp_path / "older.sqlite"
    _make(path).close()
    index_there = _drop_index(path, PASS)
    assert index_there() == 0
    with pytest.raises(fips.FipsRequiredError, match="was not created with FIPS required"):
        SQLiteMemoryVault(str(path), passphrase=PASS, auto_gate=False, require_fips=True)
    assert index_there() == 0
    SQLiteMemoryVault(str(path), passphrase=PASS, auto_gate=False).close()  # control
    assert index_there() == 1


def test_open_vault_reads_the_requirement_from_the_callers_mapping(tmp_path, plain_file, monkeypatch):
    from kibisis.config import open_vault

    if fips.failures() == []:
        pytest.skip("this process is in FIPS mode")
    keyfile = tmp_path / "key"
    keys.generate_keyfile(str(keyfile))
    settings = {keys.ENV_FILE: str(keyfile), "KIBISIS_ALLOW_PLAINTEXT": "1"}

    # In the mapping: refused, and nothing is made, not even the vault's directory.
    path = tmp_path / "made-by-open" / "v.sqlite"
    with pytest.raises(fips.FipsRequiredError):
        open_vault(str(path), env={**settings, fips.REQUIRE_FIPS_ENV: "1"})
    assert not path.parent.exists()

    # Only in the process environment: a mapping that leaves it out does not turn it off.
    monkeypatch.setenv(fips.REQUIRE_FIPS_ENV, "1")
    with pytest.raises(fips.FipsRequiredError):
        open_vault(str(path), env=settings)
    assert not path.parent.exists()

    # The mapping's own value wins over the process environment, as an explicit argument does.
    v = open_vault(str(tmp_path / "v.sqlite"), env={**settings, fips.REQUIRE_FIPS_ENV: "0"})
    assert v._require_fips is False
    v.close()


def test_a_vault_file_with_no_passphrase_is_refused_when_fips_is_required(tmp_path, fips_host, monkeypatch):
    monkeypatch.delenv("KIBISIS_PASSPHRASE", raising=False)
    monkeypatch.delenv(keys.ENV_FILE, raising=False)

    # A new file: refused before anything is made, by the argument or by the variable.
    path = tmp_path / "new.sqlite"
    with pytest.raises(fips.FipsRequiredError, match="no passphrase"):
        SQLiteMemoryVault(str(path), allow_plaintext=True, require_fips=True, auto_gate=False)
    monkeypatch.setenv(fips.REQUIRE_FIPS_ENV, "1")
    with pytest.raises(fips.FipsRequiredError, match="no passphrase"):
        SQLiteMemoryVault(str(path), allow_plaintext=True, auto_gate=False)
    monkeypatch.delenv(fips.REQUIRE_FIPS_ENV)
    assert os.listdir(tmp_path) == []

    # An existing plaintext vault: refused writable and read-only, and its directory is unchanged.
    existing = tmp_path / "plain.sqlite"
    v = SQLiteMemoryVault(str(existing), allow_plaintext=True, auto_gate=False)
    v.remember("decision", "a", "stored without a key", origin="user")
    v.close()
    before = _files(tmp_path)
    for kwargs in ({}, {"read_only": True}):
        with pytest.raises(fips.FipsRequiredError, match="no passphrase"):
            SQLiteMemoryVault(str(existing), allow_plaintext=True, require_fips=True, auto_gate=False, **kwargs)
    assert _files(tmp_path) == before

    # Control: the same call without the requirement opens and reads the entry.
    v = SQLiteMemoryVault(str(existing), allow_plaintext=True, auto_gate=False)
    assert v.get("decision", "a").content == "stored without a key"
    v.close()


def test_the_no_passphrase_refusal_leaves_the_other_cases_alone(tmp_path, plain_file, fips_host, monkeypatch):
    monkeypatch.delenv("KIBISIS_PASSPHRASE", raising=False)
    monkeypatch.delenv(keys.ENV_FILE, raising=False)

    # Without allow_plaintext the older refusal still answers first, with its own exception.
    from kibisis.protocols import EncryptionRequiredError

    with pytest.raises(EncryptionRequiredError):
        SQLiteMemoryVault(str(tmp_path / "a.sqlite"), require_fips=True, auto_gate=False)

    # A passphrase with allow_plaintext (a plain SQLite file with sealed content) still opens.
    v = SQLiteMemoryVault(
        str(tmp_path / "b.sqlite"), passphrase=PASS, allow_plaintext=True, require_fips=True, auto_gate=False
    )
    v.remember("decision", "a", "value of A", origin="user")
    assert v.get("decision", "a").content == "value of A"
    v.close()

    # An in-memory vault writes no file and is not refused.
    v = SQLiteMemoryVault(":memory:", require_fips=True, auto_gate=False)
    v.close()


def test_open_vault_passes_the_requirement_on_to_the_vault(tmp_path, plain_file, fips_host):
    from kibisis.config import open_vault

    keyfile = tmp_path / "key"
    keys.generate_keyfile(str(keyfile))
    settings = {keys.ENV_FILE: str(keyfile), "KIBISIS_ALLOW_PLAINTEXT": "1", fips.REQUIRE_FIPS_ENV: "1"}
    path = tmp_path / "v.sqlite"
    v = open_vault(str(path), env=settings)
    assert v._require_fips is True
    v.close()
    assert _meta(path, fips.SUBKEY_KDF_META) == fips.SUBKEY_PBKDF2_SEGMENTS.encode("ascii")
    v = open_vault(str(path), env=settings, read_only=True)
    assert v._require_fips is True
    v.close()


def test_a_key_file_or_token_is_not_made_in_a_process_that_fails_the_check(tmp_path, monkeypatch):
    from kibisis.mcp_http import new_token

    if fips.failures() == []:
        pytest.skip("this process is in FIPS mode")
    by_argument = tmp_path / "by-argument"
    with pytest.raises(fips.FipsRequiredError):
        keys.generate_keyfile(str(by_argument), require_fips=True)
    with pytest.raises(fips.FipsRequiredError):
        new_token(require_fips=True)
    monkeypatch.setenv(fips.REQUIRE_FIPS_ENV, "1")
    by_variable = tmp_path / "by-variable"
    with pytest.raises(fips.FipsRequiredError):
        keys.generate_keyfile(str(by_variable))
    with pytest.raises(fips.FipsRequiredError):
        new_token()
    in_new_dir = tmp_path / "new-dir" / "key"
    assert keys.main([str(in_new_dir)]) == 2
    assert sorted(p.name for p in tmp_path.iterdir()) == []  # no key, no temp file, no directory
    # Control: an explicit False wins over the variable, and the key is written.
    keys.generate_keyfile(str(by_argument), require_fips=False)
    assert len(by_argument.read_text().strip()) == 43


def test_a_key_file_asked_for_by_argument_uses_the_openssl_generator(tmp_path, fips_host):
    from kibisis.mcp_http import new_token

    path = tmp_path / "key"
    keys.generate_keyfile(str(path), require_fips=True)
    assert fips_host["random_bytes"] == [32]
    keys.stage_keyfile_rotation(str(path), require_fips=True)
    new_token(require_fips=True)
    assert fips_host["random_bytes"] == [32, 32, 32]
    keys.generate_keyfile(str(tmp_path / "other"))  # control: not asked for, not used
    assert fips_host["random_bytes"] == [32, 32, 32]


def test_a_subclass_of_the_built_in_provider_is_refused(tmp_path, plain_file, fips_host):
    class Mine(AESGCMCryptoEnvelopeProvider):
        def encrypt(self, plaintext, passphrase, aad=None):
            raise AssertionError("a subclass must not get to seal")

    with pytest.raises(fips.FipsRequiredError, match="caller-supplied crypto provider"):
        SQLiteMemoryVault(str(tmp_path / "a.sqlite"), passphrase=PASS, auto_gate=False, require_fips=True,
                          crypto_provider=Mine(require_fips=True))
    assert not (tmp_path / "a.sqlite").exists()
    # Control: the built-in class itself, created with the requirement on, is accepted.
    v = SQLiteMemoryVault(str(tmp_path / "b.sqlite"), passphrase=PASS, auto_gate=False, require_fips=True,
                          crypto_provider=AESGCMCryptoEnvelopeProvider(require_fips=True))
    v.remember("decision", "a", "value of A", origin="user")
    assert fips_host["seal"] >= 1
    v.close()


@pytest.mark.parametrize("required", [False, True])
@pytest.mark.parametrize("short", ["seven77", "eleven11111"])
def test_with_sqlcipher_rekey_refuses_a_passphrase_the_next_open_would_refuse_before_stretching_it(
    tmp_path, fips_host, monkeypatch, required, short
):
    pytest.importorskip("sqlcipher3")
    if not vault_module._sqlcipher_available():
        pytest.skip("sqlcipher3 is not usable here")
    import kibisis.crypto as crypto_module

    path = tmp_path / "v.sqlite"
    v = _make(path, require_fips=required)
    real = crypto_module.PBKDF2HMAC
    stretched = []

    class Recording:
        def __init__(self, **kwargs):
            self._inner = real(**kwargs)

        def derive(self, password):
            stretched.append(bytes(password))
            return self._inner.derive(password)

    monkeypatch.setattr(crypto_module, "PBKDF2HMAC", Recording)
    with pytest.raises(ValueError, match="at least 12 characters"):
        v.rekey(short, author_id="operator-1", origin="user")
    assert short.encode() not in stretched
    # Control: the recorder does see a passphrase that rekey accepts.
    longer = "second fips profile passphrase (test only)"
    v.rekey(longer, author_id="operator-1", origin="user")
    assert longer.encode() in stretched
    monkeypatch.setattr(crypto_module, "PBKDF2HMAC", real)
    v.close()
    v = SQLiteMemoryVault(str(path), passphrase=longer, auto_gate=False, require_fips=required)
    assert v.get("decision", "a").content == "value of A"
    v.close()


def test_an_explicit_false_on_the_vault_wins_over_the_variable_for_the_whole_open(tmp_path, plain_file, monkeypatch):
    if fips.failures() == []:
        pytest.skip("this process is in FIPS mode")
    path = tmp_path / "v.sqlite"
    _make(path).close()
    monkeypatch.setenv(fips.REQUIRE_FIPS_ENV, "1")
    v = SQLiteMemoryVault(str(path), passphrase=PASS, auto_gate=False, require_fips=False)
    assert v.get("decision", "a").content == "value of A"
    v.close()
    with pytest.raises(fips.FipsRequiredError):  # control: the variable alone still refuses
        SQLiteMemoryVault(str(path), passphrase=PASS, auto_gate=False)


def test_the_plain_file_helper_follows_the_vaults_decision_and_not_the_environment(tmp_path, plain_file, monkeypatch):
    """Called directly: a vault reaches this helper only when it converts a file from before key
    checks to SQLCipher, so the test above never runs it."""
    if fips.failures() == []:
        pytest.skip("this process is in FIPS mode")
    path = tmp_path / "v.sqlite"
    _make(path).close()
    monkeypatch.setenv(fips.REQUIRE_FIPS_ENV, "1")
    conn = sqlite3.connect(str(path))
    conn.row_factory = sqlite3.Row
    try:
        salt = bytes(conn.execute("SELECT value FROM vault_meta WHERE key = 'kdf_salt'").fetchone()[0])
        helper = SQLiteMemoryVault._plain_file_opens_under
        assert helper(conn, PASS, salt, require_fips=False) is True
        assert helper(conn, "another passphrase (test only)", salt, require_fips=False) is False
        with pytest.raises(fips.FipsRequiredError):  # control: told True, this process is refused
            helper(conn, PASS, salt, require_fips=True)
    finally:
        conn.close()


def test_where_sha256_is_offered_the_extension_returns_as_before():
    """``backend::self_check`` runs before these; where SHA-256 is offered they return as before."""
    assert kibisis_native.metadata_digest(None) == hashlib.sha256(b"{}").hexdigest()
    assert len(kibisis_native.event_hash_v3(1, 1.0, "put", "c", "k", "s", "0" * 64, "0" * 64)) == 64


_NO_SHA256_CNF = """\
openssl_conf = openssl_init

[openssl_init]
providers = provider_sect
alg_section = evp_properties

[provider_sect]
default = default_sect

[default_sect]
activate = 1

[evp_properties]
default_properties = fips=yes
"""

_NO_SHA256_CHILD = r"""
import json, sys
import kibisis_native as n
out = {}
def run(name, f):
    try:
        out[name] = ["ok", str(f())[:80]]
    except BaseException as e:
        out[name] = [type(e).__name__, [c.__name__ for c in type(e).__mro__], str(e)[:200]]
run("metadata_digest", lambda: n.metadata_digest(None))
run("event_hash_v3", lambda: n.event_hash_v3(1, 1.0, "put", "c", "k", "s", "0" * 64, "0" * 64))
run("verify_chain", lambda: n.verify_chain([], None, b"k" * 32, False))
run("coordinator", lambda: n.FileLeaseCoordinator(sys.argv[1]).dir())
run("head_mac_v1", lambda: n.head_mac_v1(b"k" * 32, 1, "0" * 64))
if hasattr(n, "aes256_gcm_seal_generated_iv"):
    run("seal", lambda: len(n.aes256_gcm_seal_generated_iv(b"k" * 32, b"p", None)))
out["sha256_provider"] = n.crypto_backend()["sha256_provider"] if hasattr(n, "crypto_backend") else None
print(json.dumps(out))
"""


def test_an_extension_that_cannot_hash_raises_and_does_not_panic(tmp_path):
    """A real process, nothing patched: OpenSSL is told to require FIPS while only its default
    provider is loaded, so it has no SHA-256 to give. The ``fips`` extension raises RuntimeError
    from every function that hashes or MACs; the default extension does not use OpenSSL and
    returns as usual."""
    import subprocess
    import sys

    config = tmp_path / "no-sha256.cnf"
    config.write_text(_NO_SHA256_CNF)
    done = subprocess.run(
        [sys.executable, "-c", _NO_SHA256_CHILD, str(tmp_path / "leases")],
        env=dict(os.environ, OPENSSL_CONF=str(config)),
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert done.returncode == 0, done.stderr[-800:]
    out = json.loads(done.stdout.strip().splitlines()[-1])
    sha256_provider = out.pop("sha256_provider")
    # The four hashing functions carry the readiness check. head_mac_v1 and the sealing call fail
    # with OpenSSL's own error in this state whether the check is there or not; they are here for
    # "no panic" only.
    hashing = ["metadata_digest", "event_hash_v3", "verify_chain", "coordinator", "head_mac_v1"]
    if NATIVE_IS_OPENSSL and not kibisis_native.crypto_backend()["fips_provider_active"]:
        # Not a FIPS host: the configuration must have taken SHA-256 away, or the first branch
        # below, which this test is for, does not run.
        assert sha256_provider is None
    if NATIVE_IS_OPENSSL and sha256_provider is None:
        for name in hashing:
            assert out[name][0] == "RuntimeError", (name, out[name])
        assert out["seal"][0] != "ok", out["seal"]
        assert "PanicException" not in {outcome[0] for outcome in out.values()}, out
    else:
        # The default extension, or a host whose OpenSSL loads its FIPS provider whatever the
        # configuration file lists (then SHA-256 is still there and nothing is refused).
        for name in hashing:
            assert out[name][0] == "ok", (name, out[name])
        assert out["metadata_digest"][1] == hashlib.sha256(b"{}").hexdigest()


def test_a_file_that_is_locked_during_the_check_is_not_opened_on_a_guess(tmp_path, plain_file, fips_host, monkeypatch):
    """Another connection holds the file for just the moment the open asks whether the vault was
    created with FIPS required (forced here: the lock is taken as soon as the check before it
    returns and let go as soon as the question has been asked, and the wait for a lock is cut from
    30 s to 50 ms). The open stops with SQLite's "locked" and the file stays in rollback mode;
    before, "locked" read as "no passphrase was ever set" and the open went on to switch the file."""
    path = tmp_path / "v.sqlite"
    _make(path).close()
    _to_rollback_mode(path, "pragma")
    before = _files(tmp_path)
    holder = sqlite3.connect(str(path), timeout=0, isolation_level=None)
    real_check = SQLiteMemoryVault._refuse_foreign_database
    real_meta = SQLiteMemoryVault._meta
    held = []

    def check_then_lock(self):
        real_check(self)
        self._conn.execute("PRAGMA busy_timeout = 50")
        holder.execute("BEGIN EXCLUSIVE")
        held.append("taken")

    def meta_then_unlock(self, key):
        try:
            return real_meta(self, key)
        finally:
            if held == ["taken"]:
                holder.execute("ROLLBACK")
                held.append("let go")

    monkeypatch.setattr(SQLiteMemoryVault, "_refuse_foreign_database", check_then_lock)
    monkeypatch.setattr(SQLiteMemoryVault, "_meta", meta_then_unlock)
    try:
        with pytest.raises(sqlite3.OperationalError, match="locked"):
            SQLiteMemoryVault(str(path), passphrase=PASS, auto_gate=False, require_fips=True)
    finally:
        holder.close()
    assert held == ["taken", "let go"]
    monkeypatch.setattr(SQLiteMemoryVault, "_refuse_foreign_database", real_check)
    monkeypatch.setattr(SQLiteMemoryVault, "_meta", real_meta)
    assert _files(tmp_path) == before
    # Control: with no lock the same open reaches its refusal, and the file is still as it was.
    with pytest.raises(fips.FipsRequiredError, match="was not created with FIPS required"):
        SQLiteMemoryVault(str(path), passphrase=PASS, auto_gate=False, require_fips=True)
    assert _files(tmp_path) == before


def _to_rollback_mode(path, how, passphrase=None):
    """Put a vault file in rollback-journal mode the way a person can from outside: by pragma, or
    by taking a ``VACUUM INTO`` copy (SQLite writes that copy in rollback mode). Returns the file."""
    module = sqlite3
    if passphrase is not None:
        import sqlcipher3 as module
    conn = module.connect(str(path))
    try:
        if passphrase is not None:
            conn.execute("PRAGMA key = '%s'" % passphrase.replace("'", "''"))
        if how == "pragma":
            assert conn.execute("PRAGMA journal_mode = delete").fetchone()[0] == "delete"
            return path
        copy = path.with_name("copy.sqlite")
        conn.execute("VACUUM INTO ?", (str(copy),))
        return copy
    finally:
        conn.close()


def _files(directory):
    return {p.name: p.read_bytes() for p in sorted(directory.iterdir()) if p.is_file()}


@pytest.mark.parametrize("how", ["pragma", "vacuum-into"])
def test_a_refused_vault_in_rollback_journal_mode_is_not_switched_to_wal(tmp_path, plain_file, fips_host, how):
    """An open switches the file to write-ahead logging, which rewrites its header. The refusal
    comes before that too."""
    _make(tmp_path / "v.sqlite").close()
    path = _to_rollback_mode(tmp_path / "v.sqlite", how)
    before = _files(tmp_path)
    assert list(before[path.name][18:20]) == [1, 1]  # the header's write and read versions: rollback
    with pytest.raises(fips.FipsRequiredError, match="was not created with FIPS required"):
        SQLiteMemoryVault(str(path), passphrase=PASS, auto_gate=False, require_fips=True)
    assert _files(tmp_path) == before
    # Control: without the requirement the same open does switch it, so the comparison above
    # would have seen a switch made by the refused open.
    SQLiteMemoryVault(str(path), passphrase=PASS, auto_gate=False).close()
    assert list(path.read_bytes()[18:20]) == [2, 2]


def test_with_sqlcipher_a_refused_vault_in_rollback_journal_mode_is_not_switched_to_wal(tmp_path, fips_host):
    pytest.importorskip("sqlcipher3")
    if not vault_module._sqlcipher_available():
        pytest.skip("sqlcipher3 is not usable here")
    path = tmp_path / "v.sqlite"
    _make(path).close()
    _to_rollback_mode(path, "pragma", PASS)
    before = _files(tmp_path)
    with pytest.raises(fips.FipsRequiredError, match="was not created with FIPS required"):
        SQLiteMemoryVault(str(path), passphrase=PASS, auto_gate=False, require_fips=True)
    assert _files(tmp_path) == before
    SQLiteMemoryVault(str(path), passphrase=PASS, auto_gate=False).close()  # control
    assert path.read_bytes() != before[path.name]
    assert _journal_mode(path, PASS) == "wal"


def _journal_mode(path, passphrase=None, set_to=None):
    """Read the file's journal mode from outside Kibisis, or set it and write once (so ``persist``
    and ``truncate`` leave their journal file behind)."""
    module = sqlite3
    if passphrase is not None:
        import sqlcipher3 as module
    conn = module.connect(str(path))
    try:
        if passphrase is not None:
            conn.execute("PRAGMA key = '%s'" % passphrase.replace("'", "''"))
        if set_to is None:
            return conn.execute("PRAGMA journal_mode").fetchone()[0]
        assert conn.execute(f"PRAGMA journal_mode = {set_to}").fetchone()[0] == set_to
        conn.execute("UPDATE vault_meta SET value = value")
        conn.commit()
        return set_to
    finally:
        conn.close()


def test_a_vault_created_with_the_requirement_opens_with_a_write_ahead_log_left_beside_it(
    tmp_path, file_kind, fips_host
):
    """The control for the read-only check: it only ever refuses, and a vault the requirement
    accepts is opened for writing afterwards, where SQLite folds the log in as it always did."""
    live = tmp_path / "live"
    copy = tmp_path / "copy"
    live.mkdir()
    copy.mkdir()
    v = _make(live / "v.sqlite", require_fips=True)
    try:
        for item in live.iterdir():
            (copy / item.name).write_bytes(item.read_bytes())
    finally:
        v.close()
    path = copy / "v.sqlite"
    assert (copy / "v.sqlite-wal").stat().st_size > 0
    v = SQLiteMemoryVault(str(path), passphrase=PASS, auto_gate=False, require_fips=True)
    try:
        assert v.get("decision", "a").content == "value of A"
        v.remember("decision", "b", "value of B", origin="user")
        assert v.get("decision", "b").content == "value of B"
    finally:
        v.close()


def _refused(path, **kwargs):
    with pytest.raises(fips.FipsRequiredError, match="was not created with FIPS required"):
        SQLiteMemoryVault(str(path), passphrase=PASS, auto_gate=False, require_fips=True, **kwargs)


def _reads_a(path):
    v = SQLiteMemoryVault(str(path), passphrase=PASS, auto_gate=False)
    try:
        return v.get("decision", "a").content
    finally:
        v.close()


@pytest.fixture(params=["plain", "sqlcipher"])
def file_kind(request, monkeypatch):
    """Each test twice: a plain SQLite file, and a SQLCipher file. Gives the passphrase a
    connection from outside needs (None for the plain file)."""
    if request.param == "plain":
        request.getfixturevalue("plain_file")
        return None
    pytest.importorskip("sqlcipher3")
    if not vault_module._sqlcipher_available():
        pytest.skip("sqlcipher3 is not usable here")
    return PASS


@pytest.mark.parametrize("mode", ["delete", "truncate", "persist", "memory", "off"])
def test_a_refused_vault_in_any_other_journal_mode_is_left_as_it_was(tmp_path, file_kind, fips_host, mode):
    path = tmp_path / "v.sqlite"
    _make(path).close()
    _journal_mode(path, file_kind, set_to=mode)
    before = _files(tmp_path)
    _refused(path)
    assert _files(tmp_path) == before
    assert _reads_a(path) == "value of A"  # control: nothing holds the file, and this open does switch it
    assert _journal_mode(path, file_kind) == "wal"
    assert _files(tmp_path)[path.name] != before[path.name]


def test_a_refused_vault_with_an_older_schema_and_another_journal_mode_is_left_as_it_was(
    tmp_path, file_kind, fips_host
):
    path = tmp_path / "older.sqlite"
    _make(path).close()
    index_there = _drop_index(path, file_kind)
    _journal_mode(path, file_kind, set_to="delete")
    before = _files(tmp_path)
    _refused(path)
    assert _files(tmp_path) == before and index_there() == 0
    assert _reads_a(path) == "value of A"  # control
    assert index_there() == 1 and _journal_mode(path, file_kind) == "wal"


@pytest.mark.parametrize("mode", ["delete", "wal"])
def test_a_refused_read_only_open_leaves_the_vault_file_as_it_was(tmp_path, file_kind, fips_host, mode):
    path = tmp_path / "v.sqlite"
    _make(path).close()
    if mode != "wal":
        _journal_mode(path, file_kind, set_to=mode)
    before = _files(tmp_path)
    _refused(path, read_only=True)
    after = _files(tmp_path)
    assert after[path.name] == before[path.name]
    # SQLite's own side files of a read-only connection to a write-ahead file are the only additions.
    assert all(after[name] == b"" or name.endswith("-shm") for name in set(after) - set(before))
    assert _reads_a(path) == "value of A"


def test_a_refused_open_leaves_the_write_ahead_log_a_process_that_never_closed_left(
    tmp_path, file_kind, fips_host
):
    """The refusal is made on a read-only connection, which reads through the log and does not fold
    it into the file. The copy is taken while the vault is open, so it holds the write-ahead log a
    killed process would have left."""
    live = tmp_path / "live"
    copy = tmp_path / "copy"
    live.mkdir()
    copy.mkdir()
    v = _make(live / "v.sqlite")
    try:
        for item in live.iterdir():
            (copy / item.name).write_bytes(item.read_bytes())
    finally:
        v.close()
    path = copy / "v.sqlite"
    assert (copy / "v.sqlite-wal").stat().st_size > 0
    before = _files(copy)
    _refused(path)
    after = _files(copy)
    assert after["v.sqlite"] == before["v.sqlite"]
    assert after["v.sqlite-wal"] == before["v.sqlite-wal"]  # not folded in, not truncated
    assert set(after) - set(before) <= {"v.sqlite-shm"}
    assert _journal_mode(path, file_kind) == "wal"
    assert _reads_a(path) == "value of A"
    _refused(path)  # still a vault created without the requirement


def test_a_refused_open_lets_sqlite_roll_back_a_journal_left_mid_transaction(tmp_path, plain_file, fips_host):
    """docs/fips.md says this is the one thing a refused open can still change. A file in rollback
    mode whose writer died mid-transaction cannot be read until the journal is rolled back, so the
    writable open judges it, and SQLite rolls it back first. The copy is taken inside a transaction
    of an outside writer that has already written pages to the file."""
    live = tmp_path / "live"
    copy = tmp_path / "copy"
    live.mkdir()
    copy.mkdir()
    _make(live / "v.sqlite").close()
    _journal_mode(live / "v.sqlite", set_to="delete")
    conn = sqlite3.connect(str(live / "v.sqlite"), isolation_level=None)
    try:
        conn.execute("PRAGMA cache_size = 1")
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("CREATE TABLE spill (x)")
        for _ in range(64):
            conn.execute("INSERT INTO spill VALUES (zeroblob(20000))")
        assert (live / "v.sqlite-journal").stat().st_size > 512
        for item in live.iterdir():
            (copy / item.name).write_bytes(item.read_bytes())
        conn.execute("ROLLBACK")
    finally:
        conn.close()
    path = copy / "v.sqlite"
    _refused(path)
    assert sorted(_files(copy)) == ["v.sqlite"]  # rolled back by SQLite, journal removed
    assert _journal_mode(path) == "delete"  # and still not switched
    check = sqlite3.connect(str(path))
    try:
        assert check.execute("SELECT count(*) FROM sqlite_master WHERE name = 'spill'").fetchone()[0] == 0
    finally:
        check.close()
    assert _reads_a(path) == "value of A"


def test_the_member_token_command_refuses_in_one_line(monkeypatch, capsys):
    import argparse

    from kibisis import __main__ as command_line

    if fips.failures() == []:
        pytest.skip("this process is in FIPS mode")
    monkeypatch.setenv(fips.REQUIRE_FIPS_ENV, "1")
    assert command_line._mcp_http_token(argparse.Namespace(name="member-1")) == 2
    shown = capsys.readouterr()
    assert shown.out == ""
    assert shown.err.startswith("mcp-http-token: FIPS is required") and shown.err.count("\n") == 1
    # Control: without the variable the command prints a token and its digest.
    monkeypatch.delenv(fips.REQUIRE_FIPS_ENV)
    assert command_line._mcp_http_token(argparse.Namespace(name="member-1")) == 0
    assert "members.json entry" in capsys.readouterr().out


def _command_line_arguments(tmp_path, db):
    """One Namespace per command that opens the configured vault, each as its parser would build it."""
    import argparse

    from kibisis.mcp_http import new_token, token_digest

    members = tmp_path / "members.json"
    members.write_text(json.dumps({"members": {"member-1": token_digest(new_token(require_fips=False))}}))
    return {
        "_mcp_http_serve": argparse.Namespace(
            members=str(members), db=str(db), scope=None, host="127.0.0.1", port=0, allow_origin=None,
            max_body_bytes=1 << 20, max_batch_size=0, max_inflight=32, socket_timeout=30.0, plaintext=True,
        ),
        "_admit": argparse.Namespace(
            db=str(db), category="decision", key="no such entry", scope=None, by="user", reviewer=None,
            note=None, adopt_keyless=False,
        ),
        "_spill_purge": argparse.Namespace(
            db=str(db), incident="INC-1", scope=None, entry=[("decision", "no such entry")], value=0,
            pattern=False, rekey=False, new_keyfile=None, dense_cache=None,
            evidence=str(tmp_path / "evidence.json"),
        ),
    }


@pytest.fixture
def command_line(monkeypatch):
    """The command-line module with a person at the terminal, and the vault key in the environment."""
    from kibisis import __main__ as module

    monkeypatch.setattr(module, "_require_tty", lambda: None)
    monkeypatch.setattr(module, "require_terminal", lambda command: None)
    monkeypatch.setenv("KIBISIS_PASSPHRASE", PASS)
    monkeypatch.delenv("KIBISIS_PASSPHRASE_FILE", raising=False)
    return module


@pytest.mark.parametrize("command", ["_mcp_http_serve", "_admit", "_spill_purge"])
def test_a_command_that_opens_the_vault_refuses_in_one_line_where_the_process_fails_the_check(
    tmp_path, plain_file, command_line, monkeypatch, capsys, command
):
    if fips.failures() == []:
        pytest.skip("this process is in FIPS mode")
    db = tmp_path / "v.sqlite"
    _make(db).close()
    args = _command_line_arguments(tmp_path, db)[command]
    before = _files(tmp_path)
    monkeypatch.setenv(fips.REQUIRE_FIPS_ENV, "1")
    capsys.readouterr()
    assert getattr(command_line, command)(args) == 2
    shown = capsys.readouterr()
    assert shown.out == ""
    assert "FIPS is required, but" in shown.err and shown.err.count("\n") == 1
    assert _files(tmp_path) == before


@pytest.mark.parametrize("command", ["_mcp_http_serve", "_admit", "_spill_purge"])
def test_a_command_that_opens_the_vault_refuses_in_one_line_a_vault_created_without_the_requirement(
    tmp_path, plain_file, fips_host, command_line, monkeypatch, capsys, command
):
    db = tmp_path / "v.sqlite"
    _make(db).close()
    args = _command_line_arguments(tmp_path, db)[command]
    before = _files(tmp_path)
    monkeypatch.setenv(fips.REQUIRE_FIPS_ENV, "1")
    capsys.readouterr()
    assert getattr(command_line, command)(args) == 2
    shown = capsys.readouterr()
    assert shown.out == ""
    assert "was not created with FIPS required" in shown.err and shown.err.count("\n") == 1
    assert _files(tmp_path) == before


def test_without_the_requirement_the_same_commands_get_past_the_open(
    tmp_path, plain_file, command_line, capsys
):
    """Control for the two tests above: the same arguments open the vault, and each command then
    stops on something of its own (a batch size of 0, an entry that is not there)."""
    db = tmp_path / "v.sqlite"
    _make(db).close()
    arguments = _command_line_arguments(tmp_path, db)
    assert command_line._mcp_http_serve(arguments["_mcp_http_serve"]) == 2
    shown = capsys.readouterr().err
    assert "FIPS" not in shown and shown.count("\n") == 1
    assert command_line._admit(arguments["_admit"]) != 0
    shown = capsys.readouterr().err
    assert "FIPS" not in shown and f"vault {db}" in shown


def test_the_evaluation_server_checks_the_process_once_before_it_listens(monkeypatch, capsys, tmp_path):
    import argparse

    from kibisis import __main__ as module

    if fips.failures() == []:
        pytest.skip("this process is in FIPS mode")
    for name in ("KIBISIS_AML_KEY_SHA256", "KIBISIS_AML_KEY_FILE", "KIBISIS_AML_KEY"):
        monkeypatch.delenv(name, raising=False)
    args = argparse.Namespace(key_sha256=None, data_dir=str(tmp_path / "aml-data"))
    monkeypatch.setenv(fips.REQUIRE_FIPS_ENV, "1")
    assert module._aml_serve(args) == 2
    shown = capsys.readouterr()
    assert shown.out == ""
    assert shown.err.startswith("aml-serve: FIPS is required, but") and shown.err.count("\n") == 1
    assert not (tmp_path / "aml-data").exists()
    # Control: without the variable it gets as far as its own first refusal (no key was given).
    monkeypatch.delenv(fips.REQUIRE_FIPS_ENV)
    assert module._aml_serve(args) == 2
    assert capsys.readouterr().err.startswith("aml-serve: no Memory System Key")
