"""Passphrase resolution for Kibisis. Keys are read from a file or the environment, never from source."""

from __future__ import annotations

import errno
import os
import re
import secrets
import stat
from typing import Mapping, Optional

from . import _atomic
from . import fips as _fips


def _new_key(require_fips: Optional[bool] = None) -> str:
    """A new random vault key: 32 random bytes as URL-safe text. With FIPS required
    (``require_fips=True``, or ``None`` and ``KIBISIS_REQUIRE_FIPS`` set) the process is checked
    first (:func:`kibisis.fips.check`, which raises ``FipsRequiredError``) and the bytes come from
    OpenSSL's random generator instead of the operating system's."""
    if _fips.required(require_fips):
        import base64

        _fips.check()
        return base64.urlsafe_b64encode(_fips.random_bytes(32)).rstrip(b"=").decode("ascii")
    return secrets.token_urlsafe(32)


MIN_PASSPHRASE_LENGTH = 12
ENV_FILE = "KIBISIS_PASSPHRASE_FILE"
ENV_VALUE = "KIBISIS_PASSPHRASE"


def _read_keyfile(path: str) -> str:
    expanded = os.path.expanduser(str(path))
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(expanded, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Key file {expanded} is not a regular file.")
        if os.name == "posix":
            if st.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
                raise PermissionError(
                    f"Key file {expanded} is readable by group or others (mode {stat.S_IMODE(st.st_mode):o}); chmod 600 it."
                )
            if hasattr(os, "getuid") and st.st_uid != os.getuid():
                raise PermissionError(
                    f"Key file {expanded} is owned by uid {st.st_uid}, expected uid {os.getuid()}."
                )
        with os.fdopen(fd, "r", encoding="utf-8") as fh:
            fd = -1
            return fh.read().strip()
    finally:
        if fd >= 0:
            os.close(fd)


def resolve_passphrase(explicit: Optional[str] = None, env: Optional[Mapping[str, str]] = None) -> Optional[str]:
    """Return the passphrase from, in order: the argument, KIBISIS_PASSPHRASE_FILE, KIBISIS_PASSPHRASE.

    A key file that is named but empty is an error (``ValueError``), not "no passphrase": a key file
    that lost its contents must never open a vault as if no key had been configured."""
    if explicit is not None:
        if not explicit:
            raise ValueError("Passphrase cannot be empty.")
        return explicit
    env = os.environ if env is None else env
    path = env.get(ENV_FILE)
    if path:
        key = _read_keyfile(path)
        if not key:
            raise ValueError(f"Key file {path} is empty; restore the key (or unset {ENV_FILE}).")
        return key
    return env.get(ENV_VALUE) or None


_TEMP_MARK = ".tmp-"
#: What follows ``.<key file name>.tmp-`` in a temp name: ``<pid>-<hex>`` and nothing else. A sweep
#: matches it whole, so the temp of another key file whose name starts with this one's is never taken
#: for its own.
_TEMP_TOKEN = re.compile(r"[0-9]+-[0-9a-f]+\Z")


def _temp_prefix(path: str) -> str:
    return "." + os.path.basename(path) + _TEMP_MARK


def _sweep_stale_temps(path: str) -> None:
    """Remove the temp files a killed :func:`generate_keyfile` for ``path`` left beside it.

    A temp is removed only once its lock has been taken here, so never while the run that made it is
    alive (that run holds the lock until the temp is gone), whatever pid either run has. A leftover is
    either a key that was never installed or, when its run was killed between the link and the
    unlink, a second name of the installed key: neither may outlive the run that made it."""
    directory = os.path.dirname(path) or "."
    prefix = _temp_prefix(path)
    try:
        names = os.listdir(directory)
    except OSError:
        return
    removed = False
    for name in names:
        if not name.startswith(prefix) or not _TEMP_TOKEN.match(name[len(prefix):]):
            continue
        full = os.path.join(directory, name)
        fd = _atomic.claim(full)
        if fd is None:
            continue
        try:
            os.unlink(full)
            removed = True
        except OSError:
            pass
        finally:
            os.close(fd)
    if removed:
        _fsync_dir(directory)


def _fsync_dir(directory: str) -> None:
    _atomic.fsync_dir(directory)


ROTATION_SUFFIX = ".next"


def stage_keyfile_rotation(path: str, *, require_fips: Optional[bool] = None) -> tuple[str, str]:
    """Write a new random key beside the key file ``path`` (as ``path + ".next"``, mode 0600) and
    return ``(pending path, new key)``. The key file itself is not touched until
    :func:`commit_keyfile_rotation`, so every open before the vault is rekeyed still reads the old key.

    Refuses (``FileExistsError``) when a pending key is already there: an earlier rotation did not
    finish, and the vault may already be under that key. Commit it or discard it first.

    ``require_fips``: as for :func:`generate_keyfile`.
    """
    if not os.path.isfile(path):
        raise FileNotFoundError(errno.ENOENT, "No key file", path)
    pending = path + ROTATION_SUFFIX
    key = _new_key(require_fips)
    fd = os.open(pending, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    try:
        view = memoryview((key + "\n").encode("utf-8"))
        while view:
            view = view[os.write(fd, view):]
        os.fsync(fd)
    finally:
        os.close(fd)
    _fsync_dir(os.path.dirname(path) or ".")
    return pending, key


def commit_keyfile_rotation(path: str) -> None:
    """Make the pending key the key in ``path``, then remove the pending file.

    The old key is overwritten where it lies (same file, then fsync) instead of being replaced by a
    rename, so a filesystem that writes in place no longer holds it. Storage that redirects writes
    (flash translation layers, copy-on-write filesystems, snapshots, backups of the key file) can
    still hold the old bytes; removing those is outside what this function can do. A run killed part
    way leaves the pending file, and running this again finishes the job.
    """
    pending = path + ROTATION_SUFFIX
    with open(pending, "rb") as handle:
        data = handle.read()
    if not data.strip():
        raise ValueError(f"Pending key file {pending} is empty.")
    fd = os.open(path, os.O_WRONLY)
    try:
        view = memoryview(data)
        while view:
            view = view[os.write(fd, view):]
        os.ftruncate(fd, len(data))
        os.fsync(fd)
        os.fchmod(fd, 0o600)
    finally:
        os.close(fd)
    os.unlink(pending)
    _fsync_dir(os.path.dirname(path) or ".")


def discard_keyfile_rotation(path: str) -> None:
    """Remove a pending key that no vault was rekeyed to."""
    try:
        os.unlink(path + ROTATION_SUFFIX)
    except FileNotFoundError:
        pass


def generate_keyfile(path: str, *, require_fips: Optional[bool] = None) -> None:
    """Create a new 256-bit random key file with mode 0600. Refuses to overwrite.

    The key is written and fsynced under a temporary name beside ``path`` and then linked into place
    in one step that fails when ``path`` exists, so ``path`` never exists without its whole key. The
    run holds a lock on the temp until it has removed it. A run killed part way leaves at most that
    temp, and the next run for ``path`` removes it first, before it checks for (and refuses) an
    existing key, so a temp that is a second name of the installed key does not survive either.

    ``require_fips`` (``None`` reads ``KIBISIS_REQUIRE_FIPS``): the process is checked before
    anything is written, and the key's bytes come from OpenSSL's random generator."""
    key = (_new_key(require_fips) + "\n").encode("utf-8")  # first: a refused process writes nothing
    directory = os.path.dirname(path) or "."
    _sweep_stale_temps(path)
    if os.path.lexists(path):
        raise FileExistsError(errno.EEXIST, "File exists", path)
    temp, fd = _atomic.create_unique(
        lambda: os.path.join(directory, f"{_temp_prefix(path)}{os.getpid()}-{secrets.token_hex(4)}")
    )
    try:
        try:
            view = memoryview(key)
            while view:
                view = view[os.write(fd, view):]
            os.fsync(fd)
            try:
                os.link(temp, path)  # atomic, and never replaces an existing file
            except FileExistsError:
                raise
            except OSError as exc:
                if exc.errno not in (errno.EPERM, errno.EOPNOTSUPP, errno.ENOSYS, errno.EXDEV, errno.EMLINK):
                    raise
                # A filesystem without hard links: an atomic rename instead, after a last check for a file
                # at ``path`` (only a concurrent creator in the instant between the two could be replaced).
                if os.path.lexists(path):
                    raise FileExistsError(errno.EEXIST, "File exists", path) from None
                os.replace(temp, path)
            _fsync_dir(directory)  # the key's own name is durable before its temp name goes
        finally:
            try:
                os.unlink(temp)  # still under the lock, so no sweep takes the temp before this
            except OSError:
                pass
        _fsync_dir(directory)
    finally:
        os.close(fd)


def main(argv: Optional[list] = None) -> int:
    """``kibisis-keygen PATH`` (or ``python -m kibisis.keys PATH``) creates a new key file (mode 0600)."""
    import sys

    args = sys.argv[1:] if argv is None else argv
    if len(args) == 1 and args[0] in ("-h", "--help"):
        print("usage: kibisis-keygen PATH   (creates a new key file; refuses to overwrite)")
        return 0
    if len(args) != 1:
        print("usage: kibisis-keygen PATH   (creates a new key file; refuses to overwrite)", file=sys.stderr)
        return 2
    path = os.path.abspath(os.path.expanduser(args[0]))
    if _fips.required():
        try:
            _fips.check()  # before the directory is made
        except _fips.FipsRequiredError as refused:
            print(f"kibisis-keygen: {refused}", file=sys.stderr)
            return 2
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    try:
        generate_keyfile(path)
    except FileExistsError:
        try:
            empty = os.path.isfile(path) and os.path.getsize(path) == 0
        except OSError:
            empty = False
        hint = " It is empty (left by an interrupted earlier version?): remove it and run again." if empty else ""
        print(f"{path} already exists; not overwriting it.{hint}", file=sys.stderr)
        return 1
    print(f"Created {path}. Set KIBISIS_PASSPHRASE_FILE={path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
