"""Opt-in checks and primitives for running Kibisis against an OpenSSL FIPS provider.

Nothing here turns FIPS mode on or loads a provider; the host decides that (on RHEL:
``fips-mode-setup --enable`` and a reboot). This module looks at what the process got, refuses to
go on when it is not what was asked for, and supplies the three operations a vault does differently
when it was asked.

Ask with ``SQLiteMemoryVault(..., require_fips=True)`` or by setting ``KIBISIS_REQUIRE_FIPS=1``.
With neither, no check runs and nothing changes.

What a vault does when FIPS is required:

* Refuses to open unless ``hashlib`` reports FIPS mode, the ``cryptography`` package's OpenSSL
  backend reports FIPS mode (a wheel from PyPI carries its own OpenSSL and fails; build the package
  against the system OpenSSL), and ``kibisis_native`` was built with its ``fips`` feature and
  reports the provider named ``fips`` answering.
* Refuses a passphrase shorter than :data:`MIN_PBKDF2_PASSPHRASE_CHARS` wherever one goes into PBKDF2.
* Refuses to open a vault file with no passphrase, whether or not ``allow_plaintext`` was given.
* Takes salts from OpenSSL's random generator (``RAND_bytes``) instead of ``os.urandom``.
* Seals with AES-256-GCM through ``kibisis_native``, which leaves the 96-bit IV to the provider
  instead of passing one in. The stored envelope has the same fields as before.
* Derives a new vault's signing, digest and term keys as three 32-byte segments of one PBKDF2 output
  (``pbkdf2-segments-v1``, recorded in the vault) instead of expanding one PBKDF2 output with HKDF.
  A vault without that record is refused, rekeyed or not; see :data:`HKDF_VAULT_REFUSAL`.

A pass means these calls reach a FIPS provider. It says nothing about whether that provider's
certificate covers the machine it runs on, it does not cover the SQLCipher page encryption (a
separate library with its own build), and it does not make this package a validated module.
"""

from __future__ import annotations

import os
from typing import Any, Dict, List, Mapping, Optional, Tuple

REQUIRE_FIPS_ENV = "KIBISIS_REQUIRE_FIPS"
_OFF = ("", "0", "false", "no", "off")

#: Shortest passphrase PBKDF2 is run on when FIPS is required (the RHEL 9 OpenSSL FIPS provider's
#: security policy sets 8 characters). The vault's own minimum, ``keys.MIN_PASSPHRASE_LENGTH``, is
#: higher and applies with or without this.
MIN_PBKDF2_PASSPHRASE_CHARS = 8

#: ``vault_meta`` key naming how a vault's signing, digest and term keys come from the passphrase.
SUBKEY_KDF_META = "subkey_kdf"
#: No record: one 32-byte PBKDF2 output expanded with HKDF-Expand under three labels. The
#: ``cryptography`` package computes HKDF-Expand as separate HMAC calls, so on a FIPS host each HMAC
#: runs in the provider but the derivation as a whole is not one of the provider's own key
#: derivation services.
SUBKEY_HKDF = "hkdf-expand-v2"
#: One PBKDF2-HMAC-SHA256 run with a 96-byte output; bytes 0-31, 32-63 and 64-95 are the signing,
#: digest and term keys, used as they come out (SP 800-132 section 5.4 option 1a). The whole
#: derivation is a single PBKDF2 call into OpenSSL.
SUBKEY_PBKDF2_SEGMENTS = "pbkdf2-segments-v1"
SUBKEY_SCHEMES = (SUBKEY_HKDF, SUBKEY_PBKDF2_SEGMENTS)

#: Why a vault that was not created with FIPS required is refused when it is, and what to do.
HKDF_VAULT_REFUSAL = (
    "FIPS is required, and this vault was not created with FIPS required: its signing, digest and "
    "term keys were made with HKDF-Expand, which is computed outside the OpenSSL provider's own key "
    "derivations. Create a vault with FIPS required and copy the entries into it (export_snapshot "
    "from this vault opened without the requirement, import_snapshot into the new one)."
)


class FipsRequiredError(RuntimeError):
    """FIPS was required and this process, this passphrase or this vault does not meet it."""


def required(flag: Optional[bool] = None, env: Optional[Mapping[str, str]] = None) -> bool:
    """Whether FIPS was asked for. An explicit ``True``/``False`` wins; ``None`` reads
    ``KIBISIS_REQUIRE_FIPS``, where anything but an empty value, ``0``, ``false``, ``no`` or ``off``
    asks for it (so a value this code does not recognise turns the requirement on, not off).

    ``env`` is a caller's settings mapping (``config.open_vault(env=...)``). When it carries the
    variable, its value decides. When it does not, the process environment still decides: a mapping
    that leaves the variable out does not switch off a requirement set for the whole process."""
    if flag is not None:
        return bool(flag)
    if env is not None and REQUIRE_FIPS_ENV in env:
        return str(env[REQUIRE_FIPS_ENV]).strip().lower() not in _OFF
    return os.environ.get(REQUIRE_FIPS_ENV, "").strip().lower() not in _OFF


def _hashlib_fips_mode() -> Optional[int]:
    try:
        import _hashlib
    except ImportError:
        return None
    get = getattr(_hashlib, "get_fips_mode", None)
    if get is None:
        return None
    try:
        return int(get())
    except Exception:  # noqa: BLE001 - an OpenSSL error while reading the property: unknown
        return None


def _cryptography_fips() -> Optional[bool]:
    try:
        from cryptography.hazmat.backends.openssl.backend import backend
    except ImportError:
        return None
    return bool(getattr(backend, "_fips_enabled", False))


def _native_report() -> Dict[str, Any]:
    """What ``kibisis_native`` says about its own cryptography. An extension from before the report
    existed computed SHA-256 and HMAC in Rust."""
    import kibisis_native

    report = getattr(kibisis_native, "crypto_backend", None)
    if report is None:
        return {"backend": "rust", "openssl_version": None, "fips_enabled": False,
                "sha256_provider": None, "fips_provider_active": False}
    return dict(report())


def _openssl_version() -> Optional[str]:
    try:
        import ssl
    except ImportError:
        return None
    return ssl.OPENSSL_VERSION


def status() -> Dict[str, Any]:
    """What this process reports, without judging it: ``required``, ``hashlib_fips_mode`` (1, 0 or
    None when unknown), ``cryptography_fips`` (True, False, or None when not installed),
    ``openssl_version`` (the library Python's ``ssl`` module links, which is where salts come from),
    ``native`` (the extension's own report) and ``generated_iv_seal`` (whether the extension can seal
    with a provider-generated IV)."""
    import kibisis_native

    return {
        "required": required(),
        "hashlib_fips_mode": _hashlib_fips_mode(),
        "cryptography_fips": _cryptography_fips(),
        "openssl_version": _openssl_version(),
        "native": _native_report(),
        "generated_iv_seal": hasattr(kibisis_native, "aes256_gcm_seal_generated_iv"),
    }


def failures() -> List[str]:
    """Reasons the process does not meet the FIPS requirement; empty when it does."""
    reasons = []
    mode = _hashlib_fips_mode()
    if mode != 1:
        reasons.append(
            "hashlib does not report FIPS mode (_hashlib.get_fips_mode() is "
            f"{'unavailable' if mode is None else mode}, expected 1)"
        )
    crypto = _cryptography_fips()
    if crypto is None:
        reasons.append("the cryptography package is not installed")
    elif not crypto:
        reasons.append(
            "the cryptography package's OpenSSL backend is not in FIPS mode (a wheel from PyPI "
            "carries its own OpenSSL; build cryptography against the system OpenSSL)"
        )
    native = _native_report()
    if native.get("backend") != "openssl":
        reasons.append(
            "kibisis_native computes SHA-256 and HMAC in Rust (build it with its fips feature so "
            "they are calls into the system OpenSSL)"
        )
    elif not native.get("fips_provider_active"):
        reasons.append(
            "kibisis_native is built against OpenSSL, but the FIPS provider is not the one "
            f"answering (provider for SHA-256: {native.get('sha256_provider')}, FIPS required by "
            f"OpenSSL's default properties: {native.get('fips_enabled')})"
        )
    return reasons


def check() -> None:
    """Raise :class:`FipsRequiredError` unless :func:`failures` is empty."""
    reasons = failures()
    if reasons:
        raise FipsRequiredError("FIPS is required, but " + "; ".join(reasons))


def check_passphrase(passphrase: str) -> None:
    """Refuse a passphrase too short to go into PBKDF2 when FIPS is required."""
    if len(passphrase) < MIN_PBKDF2_PASSPHRASE_CHARS:
        raise FipsRequiredError(
            f"FIPS is required, and PBKDF2 then takes a passphrase of at least "
            f"{MIN_PBKDF2_PASSPHRASE_CHARS} characters"
        )


def random_bytes(length: int) -> bytes:
    """``length`` bytes from OpenSSL's random generator (``RAND_bytes``), through the OpenSSL that
    Python's ``ssl`` module links. On a host in FIPS mode that generator is the provider's DRBG."""
    import ssl

    return ssl.RAND_bytes(length)


def seal(key: bytes, plaintext: bytes, aad: Optional[bytes] = None) -> Tuple[bytes, bytes, bytes]:
    """AES-256-GCM encryption with the IV generated inside the OpenSSL provider: ``(iv, ciphertext,
    tag)``. Needs ``kibisis_native`` built with its ``fips`` feature."""
    import kibisis_native

    sealer = getattr(kibisis_native, "aes256_gcm_seal_generated_iv", None)
    if sealer is None:
        raise FipsRequiredError(
            "FIPS is required, and sealing with an IV generated by the OpenSSL provider needs "
            "kibisis_native built with its fips feature"
        )
    iv, ciphertext, tag = sealer(bytes(key), bytes(plaintext), None if aad is None else bytes(aad))
    return bytes(iv), bytes(ciphertext), bytes(tag)
