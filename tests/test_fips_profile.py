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
