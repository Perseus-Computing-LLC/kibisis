"""Settings shared by the MCP server and the ``kibisis`` command: database path, scope and passphrase.

Environment variables:

- ``KIBISIS_DB_PATH``: vault file. Default: a per-user data directory (see :func:`default_data_dir`).
- ``KIBISIS_SCOPE``: the one scope a server or command works in. Default: the git checkout's project scope
  (``project:<name>-<hash>``), or ``default`` outside a git repository.
- ``KIBISIS_PASSPHRASE_FILE`` or ``KIBISIS_PASSPHRASE``: the key. Required unless
  ``KIBISIS_ALLOW_PLAINTEXT=1`` is set on purpose.
"""

from __future__ import annotations

import hashlib
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Mapping, Optional

from . import fips as _fips
from .keys import resolve_passphrase
from .vault import SQLiteMemoryVault

ENV_DB_PATH = "KIBISIS_DB_PATH"
ENV_SCOPE = "KIBISIS_SCOPE"
ENV_ALLOW_PLAINTEXT = "KIBISIS_ALLOW_PLAINTEXT"
DEFAULT_SCOPE = "default"

# Letters, digits and . _ : @ - only. Rules out '*', empty and whitespace.
_SCOPE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}$")


class ConfigError(RuntimeError):
    """Raised when the environment does not describe a usable vault."""


ENV_VERIFICATION_QUORUM = "KIBISIS_VERIFICATION_QUORUM"


def parse_verification_quorum(value: Optional[str], default: int = 2) -> int:
    """The verification quorum ``KIBISIS_VERIFICATION_QUORUM`` names: a positive decimal integer.

    Surrounding whitespace is ignored. Anything else (``''``, ``abc``, ``2.0``, ``1_0``, ``0``, ``-1``)
    raises :class:`ConfigError` with the offending value, so a bad setting is a refusal message from
    the CLIs and the server rather than a traceback. ``None`` (unset) gives ``default``.
    """
    if value is None:
        return int(default)
    text = value.strip()
    if not text.isdecimal() or not text.isascii():
        raise ConfigError(
            f"{ENV_VERIFICATION_QUORUM} must be a positive integer (number of distinct accounts that must "
            f"attest before an entry is verified), got {value!r}"
        )
    quorum = int(text)
    if quorum < 1:
        raise ConfigError(f"{ENV_VERIFICATION_QUORUM} must be at least 1, got {value!r}")
    return quorum


def default_data_dir(env: Optional[Mapping[str, str]] = None, platform: Optional[str] = None) -> Path:
    """Per-user data directory: XDG on Linux, Application Support on macOS, LOCALAPPDATA on Windows."""
    env = os.environ if env is None else env
    platform = sys.platform if platform is None else platform
    home = Path(env.get("HOME") or env.get("USERPROFILE") or Path.home())
    if platform == "darwin":
        return home / "Library" / "Application Support" / "kibisis"
    if platform.startswith("win"):
        base = env.get("LOCALAPPDATA") or env.get("APPDATA")
        return (Path(base) if base else home / "AppData" / "Local") / "kibisis"
    xdg = env.get("XDG_DATA_HOME")
    return (Path(xdg) if xdg and os.path.isabs(xdg) else home / ".local" / "share") / "kibisis"


def default_db_path(env: Optional[Mapping[str, str]] = None, platform: Optional[str] = None) -> str:
    """``KIBISIS_DB_PATH`` if set, else ``vault.sqlite`` in :func:`default_data_dir`."""
    env = os.environ if env is None else env
    explicit = env.get(ENV_DB_PATH)
    if explicit:
        return os.path.expanduser(explicit)
    return str(default_data_dir(env, platform) / "vault.sqlite")


def login_name() -> str:
    """The login name, or ``uid-<n>`` when this uid has no passwd entry (``docker run --user``, for one)."""
    import getpass

    try:
        return getpass.getuser()
    except (KeyError, OSError):  # pwd lookup failed: KeyError up to 3.12, OSError from 3.13
        return f"uid-{os.getuid()}" if hasattr(os, "getuid") else "unknown"


def validate_scope(scope: str) -> str:
    """Return ``scope`` if it names exactly one scope; raise :class:`ConfigError` otherwise."""
    if not isinstance(scope, str) or not _SCOPE_RE.match(scope):
        raise ConfigError(
            f"Scope {scope!r} is not allowed: use 1-128 letters, digits or . _ : @ - "
            "(no wildcard, no empty scope)."
        )
    return scope


GLOBAL_SCOPE = "global"
_SCOPE_SAFE = re.compile(r"[^A-Za-z0-9._-]+")


def git_root(cwd: Optional[str] = None) -> Optional[str]:
    """Absolute path of the git checkout containing ``cwd``, or None when there is none."""
    start = os.path.abspath(cwd or os.getcwd())
    if not os.path.isdir(start):
        return None
    try:
        out = subprocess.run(
            ["git", "-C", start, "rev-parse", "--show-toplevel"],
            capture_output=True, text=True, timeout=5, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if out.returncode != 0:
        return None
    root = out.stdout.strip()
    return os.path.realpath(root) if root else None


def project_scope_for(root: str) -> str:
    """The scope a checkout at ``root`` gets: ``project:<name>-<8 hex of the root path>``.

    The name is the directory's basename reduced to scope-safe characters; the digest keeps two
    checkouts with the same name at different paths apart and makes every subdirectory agree."""
    real = os.path.realpath(root)
    name = _SCOPE_SAFE.sub("-", os.path.basename(real)).strip("-") or "repo"
    digest = hashlib.sha256(real.encode("utf-8")).hexdigest()[:8]
    return validate_scope(f"project:{name[:64]}-{digest}")


def resolve_scope(env: Optional[Mapping[str, str]] = None, cwd: Optional[str] = None) -> str:
    """The scope a process works in (K-J).

    ``KIBISIS_SCOPE`` wins when set (``global`` is only ever reached this way). Otherwise, inside a git
    checkout the scope is that project's (:func:`project_scope_for` of the root), and outside one it is
    ``default``. Wildcards and empty values are refused.
    """
    env = os.environ if env is None else env
    explicit = env.get(ENV_SCOPE)
    if explicit is not None:
        return validate_scope(explicit)
    root = git_root(cwd)
    if root is not None:
        return project_scope_for(root)
    return DEFAULT_SCOPE


def plaintext_allowed(env: Optional[Mapping[str, str]] = None) -> bool:
    """True only when ``KIBISIS_ALLOW_PLAINTEXT`` is set to 1, true or yes.

    The flag allows two things, both plain on disk on purpose: a vault without a passphrase, and a
    vault with a passphrase on a host without the ``sqlcipher3`` driver (entry content sealed, the rest
    of the file plain). :func:`open_vault` relays it to the vault for both cases.
    """
    env = os.environ if env is None else env
    return env.get(ENV_ALLOW_PLAINTEXT, "").strip().lower() in ("1", "true", "yes")


#: The keyless-adoption opt-in as the library names it in a refusal, and as the CLIs spell it.
ADOPT_KEYLESS_KEYWORD = "pass adopt_keyless=True"
ADOPT_KEYLESS_FLAG = "pass --adopt-keyless"


def cli_refusal_text(exc: BaseException) -> str:
    """A vault refusal worded for a person at a CLI: the library says ``pass adopt_keyless=True``
    (its keyword); the commands that carry the opt-in call it ``--adopt-keyless``, and that is what
    the person reads. Adoption happens at the open, before any verdict runs."""
    return str(exc).replace(ADOPT_KEYLESS_KEYWORD, ADOPT_KEYLESS_FLAG)


def open_vault(
    db_path: Optional[str] = None,
    env: Optional[Mapping[str, str]] = None,
    *,
    read_only: bool = False,
    pin_quorum: bool = False,
    adopt_keyless: bool = False,
) -> SQLiteMemoryVault:
    """Open the vault the environment describes. Refuses to run without a key unless plaintext is allowed.

    Every setting comes from ``env`` (default ``os.environ``): the path, the key, the plaintext opt-in
    and ``KIBISIS_VERIFICATION_QUORUM``, which is parsed here (:func:`parse_verification_quorum`) and
    passed to the vault explicitly, so a scrubbed mapping isolates the vault from the process
    environment for the quorum too. A mapping that names no quorum leaves it to the vault's default
    and the file's stored value.

    ``pin_quorum=True`` lets this open store the quorum in the vault file (on first open, or when it
    raises the stored one). Only the review verdicts and ``admit`` pass it, behind their terminal
    check; the servers, ``review list``, the OKF commands and embedders adopt the stored quorum and
    never pin one.

    ``adopt_keyless=True`` is the opt-in for giving a passphrase to a plain file that holds content and
    no salt (R5-1): without it such an open is refused, since a keyed vault whose records a file
    writer removed looks the same; with it the entries are adopted as model-origin candidates. Only the
    operator CLIs behind the terminal check pass it (``--adopt-keyless``); the servers and the OKF
    commands never do. The library's refusal names the keyword; a CLI prints it through
    :func:`cli_refusal_text` so the person reads the flag they have.

    ``read_only=True`` opens an existing vault without changing a byte of the vault file (no SQLCipher
    conversion, integrity upgrade or index build; every write is refused) and does not create a missing
    one. SQLite may still create an empty ``-wal`` and a ``-shm`` beside a WAL-mode vault and leave them;
    the next writable open removes them.
    """
    env = os.environ if env is None else env
    # KIBISIS_REQUIRE_FIPS in ``env`` decides; a mapping without it leaves the process's own value
    # in force. Checked first, so a process that fails it reads no key file and makes no directory.
    require_fips = _fips.required(env=env)
    if require_fips:
        _fips.check()
    path = db_path or default_db_path(env)
    passphrase = resolve_passphrase(env=env)
    allow_plaintext = plaintext_allowed(env)
    named = env.get(ENV_VERIFICATION_QUORUM)
    quorum = parse_verification_quorum(named) if named is not None and named.strip() else None
    if not passphrase and not allow_plaintext:
        raise ConfigError(
            "No key: set KIBISIS_PASSPHRASE_FILE to a key file (create one with `kibisis-keygen PATH` or "
            "`python -m kibisis.keys PATH`) or set KIBISIS_PASSPHRASE. To store memory unencrypted on purpose, "
            "set KIBISIS_ALLOW_PLAINTEXT=1."
        )
    if read_only:
        if path == ":memory:" or not os.path.isfile(path):
            raise ConfigError(f"No vault at {path} (nothing to read).")
        return SQLiteMemoryVault(
            path, passphrase=passphrase, allow_plaintext=allow_plaintext and not passphrase, read_only=True,
            verification_quorum=quorum, env=env, adopt_keyless=adopt_keyless, require_fips=require_fips,
        )
    if path != ":memory:":
        os.makedirs(os.path.dirname(os.path.abspath(path)), mode=0o700, exist_ok=True)
    return SQLiteMemoryVault(
        path, passphrase=passphrase, allow_plaintext=allow_plaintext, verification_quorum=quorum, env=env,
        pin_quorum=pin_quorum, adopt_keyless=adopt_keyless, require_fips=require_fips,
    )
