"""``python -m kibisis`` — operator commands.

``admit`` needs a person at the keyboard. ``okf-export`` and ``okf-check`` (P13.1) project the
vault into an OKF v0.2 bundle and check one; ``okf-export`` opens the vault read-only (no
conversion, upgrade or index build) and never changes the vault file's bytes, though SQLite may leave
an empty ``-wal`` and a ``-shm`` beside a WAL-mode vault; ``okf-check`` opens no vault. ``okf-import``
(P13.2) diffs a bundle into the vault as model-origin candidates; ``--dry-run`` opens it read-only and
writes nothing.
Every subcommand resolves the vault the same way: ``--db``, else ``KIBISIS_DB_PATH``, else the
per-user data directory (``kibisis.config.default_db_path``).
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any, Dict, Mapping, Optional, Tuple

from .config import ConfigError, cli_refusal_text, default_db_path, open_vault, resolve_scope, validate_scope
from ._operator import NotInteractive, account_identity, require_terminal
from . import fips as _fips
from .fips import FipsRequiredError
from .protocols import EncryptionRequiredError
from .vault import ORIGINS, AdmissionRefused, SQLiteMemoryVault

_DB_HELP = "vault path (default: $KIBISIS_DB_PATH, else the per-user vault the MCP server and kibisis-review use)"


def __getattr__(name: str) -> str:
    # ``DEFAULT_DB_PATH`` used to be computed once at import from a path nothing else used. It is now
    # the same vault every subcommand opens, read when asked so a later env change is honoured.
    if name == "DEFAULT_DB_PATH":
        return default_db_path()
    raise AttributeError(name)

__all__ = ["NotInteractive", "main"]

#: Names a key file for the source vault of ``merge`` when it has its own passphrase.
ENV_SOURCE_PASSPHRASE_FILE = "KIBISIS_SOURCE_PASSPHRASE_FILE"


def _printable(text: object) -> str:
    """``text`` with control and format characters shown as escapes, for a line on the terminal.

    A path, a key or a conflict id can hold bytes the terminal would obey; a refusal or a question
    that names one must not."""
    return "".join(
        ch if ch.isprintable() else ch.encode("unicode_escape").decode("ascii") for ch in str(text)
    )


def _missing_vault(db: Optional[str], which: str = "") -> Optional[str]:
    """The refusal for a path that holds no vault file, or ``None`` when one is there.

    ``tui``, ``conflicts`` and ``merge`` work on vaults that exist. Opening a mistyped path would
    create an empty vault there, and its empty queue reads as "nothing to review"."""
    resolved = db or default_db_path()
    if resolved != ":memory:" and os.path.isfile(resolved):
        return None
    return f"refused{which}: no vault at {_printable(resolved)}; nothing was created"


def _confirmed(question: str) -> bool:
    """Ask on the terminal. Only the typed word ``yes`` confirms; Enter alone or end of input is no."""
    try:
        return input(question).strip().lower() == "yes"
    except EOFError:
        return False


def _typed_incident(question: str) -> str:
    """The incident id as the person typed it. End of input is an empty answer, which matches no id."""
    try:
        return input(question).strip()
    except EOFError:
        return ""


def _read_redaction_key(path: Optional[str]) -> Optional[bytes]:
    """The bytes of a ``--redaction-key`` file, parsed as soon as they are read.

    ``OSError`` when the file cannot be read; ``ValueError`` when it does not hold a private signing
    key this code signs with. The file is checked whether or not the rows named need a co-signature:
    a wrong file must not end with "redacted" as if the key had taken part."""
    if not path:
        return None
    data = Path(path).read_bytes()
    from cryptography.exceptions import UnsupportedAlgorithm

    from ._vault_audit import _redaction_pin_for_private

    try:
        _redaction_pin_for_private(data)
    except (ValueError, UnsupportedAlgorithm):
        raise ValueError(
            "--redaction-key needs a PEM private signing key (ECDSA P-384 or Ed25519) that is not "
            "passphrase-protected; the file given is not one. Nothing was changed"
        ) from None
    return data


def _read_redaction_pubkey(path: Optional[str]) -> Optional[bytes]:
    """The bytes of a ``--redaction-pubkey`` file, parsed as soon as they are read.

    ``OSError`` when the file cannot be read; ``ValueError`` when it does not hold a public key this
    code verifies co-signatures with, whatever the vault holds."""
    if not path:
        return None
    data = Path(path).read_bytes()
    from ._vault_audit import _redaction_pubkey_pin

    if _redaction_pubkey_pin(data) is None:
        raise ValueError(
            "--redaction-pubkey needs a PEM public key (ECDSA P-384 or Ed25519); the file given is not one"
        )
    return data


def _journal_problem(vault: SQLiteMemoryVault) -> Optional[str]:
    """Why the journal does not verify (the text ``verify`` prints), or ``None`` when it does."""
    if vault.verify_audit_chain():
        return None
    return str(getattr(vault, "last_chain_error", None) or "the journal does not verify")


#: What the ``conflicts`` listing prints in place of content labelled confidential. The operator
#: screen shows "(hidden: labelled confidential; press s to show)" for the same conflicts.
_HIDDEN_CONTENT = "(hidden: labelled confidential; --show-content prints it)"


def _labelled_confidential(metadata: Any) -> bool:
    """The screen's rule (``tui._is_confidential``), copied: importing the screen needs curses."""
    if not isinstance(metadata, dict):
        return False
    return str(metadata.get("sensitivity", "")).strip().lower() == "confidential"


def _without_confidential_content(item: Mapping[str, Any]) -> Dict[str, Any]:
    """One listed conflict with the content of its sides replaced by :data:`_HIDDEN_CONTENT` when a
    side is labelled ``sensitivity: confidential``.

    As on the screen, one labelled side hides the content of every side of that conflict: the sides
    are versions of one entry, and the unlabelled version usually holds most of the labelled text.
    Everything else (names, digests, labels, times) is listed as before."""
    shown = dict(item)
    sides = [side for side in ("local", "peer", "base") if isinstance(shown.get(side), dict)]
    if not any(_labelled_confidential(shown[side].get("metadata")) for side in sides):
        return shown
    for side in sides:
        if "content" in shown[side]:
            shown[side] = {**shown[side], "content": _HIDDEN_CONTENT}
    return shown


class _RefusePassphraseOption(argparse.Action):
    """``merge --source-passphrase``, ``--target-passphrase`` and ``--passphrase``: registered so that
    the refusal is this fixed text and not the argument parser's "unrecognized arguments", which
    repeats what followed the option. The option takes the rest of the command line, so the passphrase
    a person typed after it is never looked at, whatever it starts with."""

    def __call__(self, parser: argparse.ArgumentParser, namespace: Any, values: Any, option_string: Any = None) -> None:
        parser.exit(
            2,
            "refused: merge takes no passphrase on the command line, where the process listing and the "
            "shell history would show it. Name the source vault's key file with --source-passphrase-file "
            f"or {ENV_SOURCE_PASSPHRASE_FILE}; the target vault's key file is named by "
            "KIBISIS_PASSPHRASE_FILE. Nothing was changed\n",
        )


def _require_tty() -> None:
    """``admit --by user`` asserts a person is present; refuse when stdin is not a terminal.

    An agent driving a shell tool, a cron job or a pipe has no TTY, so this check keeps the
    human path from being replayed by automation. There is no environment-variable escape: an
    agent can set a variable as easily as a person can, so one would turn the gate into a
    convention. The test suite drives this through a pseudo-terminal instead.
    """
    require_terminal("admit")


def _admit(args: argparse.Namespace) -> int:
    try:
        _require_tty()
    except NotInteractive as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 3
    # The same vault, key and scope the MCP server and the review CLI use, so a person admits the
    # entry the agent wrote, not a namesake in another file or scope.
    try:
        scope = validate_scope(args.scope) if args.scope is not None else resolve_scope()
        # A person at a terminal: the one open that may pin the quorum, and the one that may adopt the
        # entries of a vault file that has no salt (--adopt-keyless, R5-1).
        vault = open_vault(args.db, pin_quorum=True, adopt_keyless=bool(args.adopt_keyless))
    except (ConfigError, EncryptionRequiredError, FipsRequiredError) as exc:
        print(f"refused: {cli_refusal_text(exc)}", file=sys.stderr)
        return 2
    except (ValueError, PermissionError) as exc:  # wrong passphrase, not a vault, a keyless file without the flag
        print(f"refused: {cli_refusal_text(exc)}", file=sys.stderr)
        return 2
    print(f"vault {vault.db_path}  scope {scope!r}", file=sys.stderr)
    if vault.verification_quorum == 1:
        print("quorum 1 — one account verifies", file=sys.stderr)
    reviewer = account_identity()
    try:
        entity = vault.admit(
            args.category,
            args.key,
            reviewer=reviewer,
            reviewer_origin=args.by,
            note=args.note,
            scope=scope,
            reviewer_label=args.reviewer,
        )
    except AdmissionRefused as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 2
    except KeyError:
        from .review import _not_found

        _not_found(vault, args.category, args.key, scope, prog="error")
        return 1
    finally:
        vault.close()
    state = entity.epistemic_state.value if hasattr(entity.epistemic_state, "value") else entity.epistemic_state
    pending = (entity.metadata or {}).get("verification_pending")
    waiting = f"; {pending['have']} of {pending['need']} approvals" if pending else ""
    label = f" as {args.reviewer!r}" if args.reviewer and args.reviewer != reviewer else ""
    print(
        f"{args.category}:{args.key} [scope={scope}] in {vault.db_path} is now {state}{waiting} "
        f"(origin={entity.origin}, reviewed by account {reviewer}{label}, --by {args.by})"
    )
    return 0


def _open_okf_vault(db: Optional[str], *, read_only: bool) -> Tuple[Optional[SQLiteMemoryVault], int]:
    """Open the vault an OKF command works on: the same path and key rules as every other subcommand
    (``--db``, else KIBISIS_DB_PATH, else the XDG data dir; KIBISIS_ALLOW_PLAINTEXT). Never creates one."""
    path = db or default_db_path()
    if not os.path.isfile(path):
        print(f"error: no vault at {path}", file=sys.stderr)
        return None, 1
    try:
        return open_vault(path, read_only=read_only), 0
    except ConfigError as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return None, 2
    except Exception as exc:  # wrong or missing passphrase, not a vault, unreadable
        print(f"error: cannot open the vault at {path}: {type(exc).__name__}: {exc}", file=sys.stderr)
        return None, 1


def _okf_export(args: argparse.Namespace) -> int:
    from .okf.export import ExportError, GateRefused, command_gate, export_bundle
    from .okf.profile import ProfileError, load_profile

    try:
        profile = load_profile(args.profile)
    except ProfileError as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 2
    try:
        gate = command_gate(args.gate_cmd, verbose=args.gate_verbose) if args.gate_cmd is not None else None
    except (ExportError, ValueError) as exc:
        print(f"refused: --gate-cmd: {exc}", file=sys.stderr)
        return 2
    vault, rc = _open_okf_vault(args.db, read_only=True)  # an export reads the vault and never changes it
    if vault is None:
        return rc
    try:
        report = export_bundle(vault, profile, args.out, at=args.at, ungated=args.ungated, bundle_gate=gate)
    except GateRefused as exc:
        print(f"refused: {exc}; nothing was written to {args.out}", file=sys.stderr)
        return 4
    except ExportError as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 2
    finally:
        vault.close()
    print(json.dumps(report.summary(), sort_keys=True))
    return 0


def _okf_check(args: argparse.Namespace) -> int:
    from .okf.check import check_bundle

    result = check_bundle(args.bundle)
    if args.json:
        print(json.dumps(result.as_dict(), sort_keys=True, indent=2))
    else:
        for f in result.errors:
            print(f"error: {f.path}: [{f.code}] {f.message}")
        for f in result.notes:
            print(f"note: {f.path}: [{f.code}] {f.message}")
        print(f"okf-check: {result.files_checked} files, {len(result.errors)} errors, {len(result.notes)} notes")
    return 0 if result.ok else 1


def _okf_import(args: argparse.Namespace) -> int:
    from .okf.importer import BundleImportError, import_bundle
    from .okf.profile import ProfileError, default_profile, load_profile

    try:
        profile = load_profile(args.profile) if args.profile is not None else default_profile()
    except ProfileError as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 2
    if os.path.islink(args.bundle) or not os.path.isdir(args.bundle):
        print(f"refused: no bundle directory at {args.bundle}", file=sys.stderr)
        return 2
    # --dry-run reads the vault and never changes it; a real import never creates a vault either.
    vault, rc = _open_okf_vault(args.db, read_only=args.dry_run)
    if vault is None:
        return rc
    try:
        report = import_bundle(vault, args.bundle, profile=profile, dry_run=args.dry_run)
    except BundleImportError as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 2
    finally:
        vault.close()
    print(json.dumps(report.summary(), sort_keys=True))
    return 0


def _aml_key_sha256(args: argparse.Namespace) -> str | None:
    """SHA-256 of the Memory System Key: given as a digest, or hashed from a key file or the environment."""
    from .aml_adapter import key_digest
    from .keys import _read_keyfile

    digest = args.key_sha256 or os.environ.get("KIBISIS_AML_KEY_SHA256")
    if digest:
        return digest
    path = os.environ.get("KIBISIS_AML_KEY_FILE")
    key = _read_keyfile(path) if path else os.environ.get("KIBISIS_AML_KEY")
    return key_digest(key) if key else None


def _aml_serve(args: argparse.Namespace) -> int:
    import logging

    from .aml_adapter import AMLConfig, run_server
    from .keys import resolve_passphrase

    # Evaluation traffic is not mirrored into an operator's Argus ledger unless ARGUS_LEDGER_PATH says so.
    os.environ.setdefault("ARGUS_LEDGER_PATH", "")
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    if _fips.required():
        # Every per-user vault reads the same variable and would refuse on its own, one request at a
        # time. Say it once, before listening.
        try:
            _fips.check()
        except FipsRequiredError as refused:
            print(f"aml-serve: {refused}", file=sys.stderr)
            return 2
    try:
        digest = _aml_key_sha256(args)
    except (OSError, ValueError) as exc:
        print(f"aml-serve: {exc}", file=sys.stderr)
        return 2
    if not digest:
        print("aml-serve: no Memory System Key: set KIBISIS_AML_KEY_SHA256 (hex SHA-256 of the key), "
              "KIBISIS_AML_KEY_FILE (a mode-600 file holding the key) or KIBISIS_AML_KEY", file=sys.stderr)
        return 2
    passphrase = None
    if not args.plaintext:
        try:
            passphrase = resolve_passphrase()
        except (OSError, ValueError) as exc:
            print(f"aml-serve: {exc}", file=sys.stderr)
            return 2
        if not passphrase:
            print("aml-serve: no vault key: set KIBISIS_PASSPHRASE_FILE or KIBISIS_PASSPHRASE, "
                  "or pass --plaintext to store evaluation data unencrypted", file=sys.stderr)
            return 2
    try:
        config = AMLConfig(data_dir=args.data_dir, key_sha256=digest, passphrase=passphrase,
                           candidates=args.candidates, context_before=args.context_before,
                           max_inflight=args.max_inflight, max_open_vaults=args.max_open_vaults,
                           retention_days=args.retention_days, socket_timeout=args.socket_timeout,
                           max_connections=args.max_connections, word_forms=args.word_forms,
                           resolve_dates=args.resolve_dates, fill_tokens=args.fill_tokens,
                           dense_model=args.dense, dense_fusion=args.dense_fusion,
                           dense_weight=args.dense_weight, dense_cache_dir=args.dense_cache_dir)
    except ValueError as exc:
        print(f"aml-serve: {exc}", file=sys.stderr)
        return 2
    try:
        run_server(config, host=args.host, port=args.port)
    except (EncryptionRequiredError, ValueError) as exc:
        print(f"aml-serve: {exc}", file=sys.stderr)
        return 2
    return 0


def _mcp_http_serve(args: argparse.Namespace) -> int:
    import logging

    from .mcp_http import HTTPConfig, load_members, run_server

    # A shared vault's traffic is not mirrored into an operator's Argus ledger unless ARGUS_LEDGER_PATH says so.
    os.environ.setdefault("ARGUS_LEDGER_PATH", "")
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    try:
        members = load_members(args.members)
        scope = validate_scope(args.scope or os.environ.get("KIBISIS_SCOPE") or "team")
        vault = open_vault(args.db)
    except (OSError, ValueError, ConfigError, EncryptionRequiredError, FipsRequiredError) as exc:
        print(f"mcp-http-serve: {exc}", file=sys.stderr)
        return 2
    try:
        if not vault.encrypted_at_rest and not args.plaintext:
            print("mcp-http-serve: the vault is not encrypted at rest (needs sqlcipher3 and a key); "
                  "pass --plaintext to serve it anyway", file=sys.stderr)
            return 2
        try:
            config = HTTPConfig(
                members=members,
                scope=scope,
                allowed_origins=tuple(args.allow_origin or ()),
                max_body_bytes=args.max_body_bytes,
                socket_timeout=args.socket_timeout,
                max_batch_size=args.max_batch_size,
                max_inflight=args.max_inflight,
            )
        except ValueError as exc:
            print(f"mcp-http-serve: {exc}", file=sys.stderr)
            return 2
        run_server(vault, config, host=args.host, port=args.port)
    finally:
        vault.close()
    return 0


def _mcp_http_token(args: argparse.Namespace) -> int:
    from .mcp_http import _MEMBER_RE, new_token, token_digest

    if not _MEMBER_RE.match(args.name):
        print("mcp-http-token: member name must be 1-64 of a-z 0-9 . _ - (lowercase)", file=sys.stderr)
        return 2
    try:
        token = new_token()
    except FipsRequiredError as refused:  # KIBISIS_REQUIRE_FIPS is set and the process fails the check
        print(f"mcp-http-token: {refused}", file=sys.stderr)
        return 2
    print(f"token  (give to {args.name} only; it is not stored): {token}")
    print(f'members.json entry: "{args.name}": "{token_digest(token)}"')
    return 0


def _spill_purge(args: argparse.Namespace) -> int:
    """A person's command: nothing here reads the pattern, a value or a passphrase from the command
    line, and none of them is printed."""
    import getpass
    import re

    from . import keys
    from ._vault_spill import refuse_ids_that_hold_a_value

    try:
        require_terminal("spill-purge")
    except NotInteractive as exc:
        print(f"refused: {exc} (spill-purge is run by a person at a terminal)", file=sys.stderr)
        return 3
    if not (args.entry or args.value or args.pattern):
        print("refused: name what to purge with --entry, --value or --pattern", file=sys.stderr)
        return 2
    keyfile = os.environ.get(keys.ENV_FILE) or None
    if args.rekey and not keyfile and not args.new_keyfile:
        print(
            "refused: --rekey needs somewhere to put the new key. The vault's passphrase comes from "
            f"{keys.ENV_VALUE}; add --new-keyfile PATH and point {keys.ENV_FILE} at it afterwards.",
            file=sys.stderr,
        )
        return 2
    refusal = _missing_vault(args.db)
    if refusal:
        # Before the open: a writable open of a mistyped path would create a vault there, and the
        # purge of that empty vault would end with "after-check passed".
        print(refusal, file=sys.stderr)
        return 2
    try:
        # Read and parsed before the vault is opened and before any prompt: a key file that cannot be
        # read or is not a signing key stops the command here, not after the values were typed.
        redaction_key_bytes = _read_redaction_key(getattr(args, "redaction_key", None))
    except OSError as exc:
        print(f"refused: cannot read --redaction-key: {exc}", file=sys.stderr)
        return 2
    except ValueError as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 2
    try:
        scope = validate_scope(args.scope) if args.scope is not None else resolve_scope()
        vault = open_vault(args.db)
    except (ConfigError, EncryptionRequiredError, FipsRequiredError, ValueError, PermissionError) as exc:
        print(f"refused: {cli_refusal_text(exc)}", file=sys.stderr)
        return 2
    pending: Optional[str] = None
    try:
        entries = [(category, key, scope) for category, key in (args.entry or [])]
        missing = vault.spill_entries_not_found(entries)
        if missing:
            # Before anything is typed or purged: a mistyped name must not read as a completed purge.
            names = ", ".join(_printable(f"{category}:{key} [scope={where}]") for category, key, where in missing)
            print(f"refused: no entry {names}; nothing was purged and no evidence was written", file=sys.stderr)
            return 2
        values = []
        for number in range(args.value):
            values.append(getpass.getpass(f"value {number + 1} of {args.value} (not shown, not stored): "))
        pattern = getpass.getpass("pattern (not shown, not stored): ") if args.pattern else None
        author = re.sub(r"[^A-Za-z0-9._:@-]", "_", account_identity())[:128] or "operator"
        # The typed values and the pattern against the two ids, before the question. The purge asks
        # again with the values it locates in the vault (the content of named entries, what the
        # pattern finds); it does not compare the pattern itself with the ids, the command does.
        refuse_ids_that_hold_a_value(args.incident, author, values, pattern)
        print(f"vault {vault.db_path}  incident {args.incident}", file=sys.stderr)
        print(
            "This deletes every copy of the matched values in every scope, blocks them from being written "
            "again, and cannot be undone. Stop every other process that uses this vault first.",
            file=sys.stderr,
        )
        if _typed_incident("Type the incident id to continue: ") != args.incident:
            print("refused: incident id did not match; nothing was changed", file=sys.stderr)
            return 2
        new_passphrase = commit = source = None
        if args.rekey:
            if args.new_keyfile:
                keys.generate_keyfile(args.new_keyfile)
                new_passphrase = keys.resolve_passphrase(env={keys.ENV_FILE: args.new_keyfile})
                source = "keyfile" if keyfile else "environment"
            else:
                pending, new_passphrase = keys.stage_keyfile_rotation(keyfile)
                source = "keyfile"
                commit = lambda: keys.commit_keyfile_rotation(keyfile)  # noqa: E731
        record = vault.spill_purge(
            incident_id=args.incident, author_id=author,
            entries=entries,
            values=values, pattern=pattern, new_passphrase=new_passphrase, passphrase_source=source,
            commit_passphrase_source=commit, dense_caches=args.dense_cache or [],
            evidence_path=args.evidence, origin="user",
            redact_journal=not getattr(args, "no_redact_journal", False),
            redaction_signing_key=redaction_key_bytes,
        )
        pending = None
    except (ValueError, PermissionError, OSError, KeyError) as exc:
        print(f"refused: {cli_refusal_text(exc)}", file=sys.stderr)
        return 2
    finally:
        if pending is not None:
            # The purge stopped. If the page key had already changed, the pending key is the vault's key.
            if vault.passphrase == new_passphrase:
                keys.commit_keyfile_rotation(keyfile)
            else:
                keys.discard_keyfile_rotation(keyfile)
        vault.close()
    counts, check = record["counts"], record["after_check"]
    print(
        f"purged {counts['values']} value(s), {counts['entries_deleted']} entr(ies); "
        f"after-check {'passed' if check['passed'] else 'DID NOT PASS'}; evidence written to {args.evidence}",
        file=sys.stderr,
    )
    for item in record["outstanding"]:
        print(f"outstanding: {item['code']}" + (f" ({item['count']})" if item["count"] is not None else ""),
              file=sys.stderr)
    if args.rekey and args.new_keyfile:
        print(
            f"The vault now opens with the key in {args.new_keyfile}. Set {keys.ENV_FILE} to it and remove "
            "every copy of the old passphrase.",
            file=sys.stderr,
        )
    return 0 if check["passed"] else 1


def _redact_journal(args: argparse.Namespace) -> int:
    """Principal-only command to redact specific audit_journal rows without breaking the hash chain."""
    import re

    try:
        require_terminal("redact-journal")
    except NotInteractive as exc:
        print(f"refused: {exc} (redact-journal is run by a person at a terminal)", file=sys.stderr)
        return 3
    if not args.sequence:
        print("refused: pass at least one --sequence N to redact", file=sys.stderr)
        return 2
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", args.incident):
        # The rule spill-purge enforces; the id becomes the key of a journal row.
        print(
            "refused: --incident must be 1 to 64 characters: letters, digits, '.', '_' or '-', "
            "starting with a letter or digit",
            file=sys.stderr,
        )
        return 2
    refusal = _missing_vault(args.db)
    if refusal:
        # Before the open: a writable open of a mistyped path would create a vault there.
        print(refusal, file=sys.stderr)
        return 2
    try:
        # Read and parsed before the question: a key file that cannot be read, or that is not a
        # signing key, stops the command here whatever the format of the rows named.
        key_bytes = _read_redaction_key(args.redaction_key)
    except OSError as exc:
        print(f"refused: cannot read --redaction-key: {exc}", file=sys.stderr)
        return 2
    except ValueError as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 2
    try:
        vault = open_vault(args.db)
    except (ConfigError, EncryptionRequiredError, FipsRequiredError, ValueError, PermissionError) as exc:
        print(f"refused: {cli_refusal_text(exc)}", file=sys.stderr)
        return 2
    try:
        # Both checks come before the question. A journal that does not verify is not changed further:
        # the person is told why, as ``verify`` would tell them.
        problem = _journal_problem(vault)
        if problem is not None:
            print(
                f"refused: the audit journal of this vault does not verify ({problem}); nothing was changed",
                file=sys.stderr,
            )
            return 2
        named = sorted(set(args.sequence))
        present = vault.journal_rows_named(named)
        absent = [number for number in named if number not in present]
        if absent:
            print(
                "refused: no journal row with sequence "
                + ", ".join(str(number) for number in absent)
                + "; nothing was changed",
                file=sys.stderr,
            )
            return 2
        already = [number for number in named if present[number]]
        print(
            f"vault {vault.db_path}  incident {args.incident}  sequences {named}",
            file=sys.stderr,
        )
        if _typed_incident("Type the incident id to redact these journal rows: ") != args.incident:
            print("refused: incident id did not match; nothing was changed", file=sys.stderr)
            return 2
        author = re.sub(r"[^A-Za-z0-9._:@-]", "_", account_identity())[:128] or "operator"
        result = vault.redact_journal_rows(
            incident_id=args.incident,
            author_id=author,
            sequences=args.sequence,
            origin="user",
            cause=args.cause,
            redaction_signing_key=key_bytes,
        )
    except (ValueError, PermissionError, OSError) as exc:
        print(f"refused: {cli_refusal_text(exc)}", file=sys.stderr)
        return 2
    finally:
        vault.close()
    print(
        f"redacted {len(result['redacted_sequences'])} row(s) "
        f"(legacy={len(result['legacy_sequences'])}, event_sequence={result['event_sequence']})"
        + (
            "; already redacted, left as they were: " + ", ".join(str(number) for number in already)
            if already else ""
        ),
        file=sys.stderr,
    )
    return 0


def _source_env(args: argparse.Namespace) -> Optional[Mapping[str, str]]:
    """The environment the source vault of ``merge`` is opened with, or ``None`` for the process's.

    A source vault with its own passphrase gets it from a key file (``--source-passphrase-file`` or
    ``KIBISIS_SOURCE_PASSPHRASE_FILE``), read with the checks every key file gets. There is no option
    that takes the passphrase itself: it would sit in the process listing and the shell history."""
    from . import keys

    keyfile = args.source_passphrase_file or os.environ.get(ENV_SOURCE_PASSPHRASE_FILE) or None
    if not keyfile:
        return None
    env = dict(os.environ)
    env.pop(keys.ENV_VALUE, None)
    env[keys.ENV_FILE] = keyfile
    return env


def _merge(args: argparse.Namespace) -> int:
    """Principal-only symmetric 3-way merge of two Kibisis vaults."""
    import re
    from .vault import merge_vaults

    if not args.dry_run:
        try:
            require_terminal("merge")
        except NotInteractive as exc:
            print(f"refused: {exc} (merge is run by a person at a terminal; use --dry-run to preview)", file=sys.stderr)
            return 3
    for db, which in ((args.target, " (target)"), (args.source, " (source)")):
        refusal = _missing_vault(db, which)
        if refusal:
            print(refusal, file=sys.stderr)
            return 2
    try:
        # Read and parsed before either vault is opened: a file that is not a signing key stops the
        # command here, whether or not the merge would come to co-sign anything.
        key_bytes = _read_redaction_key(args.redaction_key)
    except OSError as exc:
        print(f"refused: cannot read --redaction-key: {exc}", file=sys.stderr)
        return 2
    except ValueError as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 2
    source_env = _source_env(args)
    source_hint = "" if source_env is not None else (
        "; if the source vault has its own passphrase, name its key file with "
        f"--source-passphrase-file or {ENV_SOURCE_PASSPHRASE_FILE}"
    )

    def older_file(label: str, db: str, env: Optional[Mapping[str, str]], hint: str) -> Optional[str]:
        """Under --dry-run: the refusal for a vault that cannot be read, or that the first writable
        open would upgrade; ``None`` when a writable open leaves its schema and vault_meta as they are.

        The dry run itself needs writable handles (it works inside a write transaction that is rolled
        back), and the first writable open of a file an older release wrote upgrades that file. So
        each vault is asked first, on a read-only handle, whether a writable open would change it."""
        try:
            probe = open_vault(db, env=env, read_only=True)
        except (ConfigError, EncryptionRequiredError, FipsRequiredError, ValueError, PermissionError, OSError) as exc:
            return f"refused ({label}): {cli_refusal_text(exc)}{hint}"
        try:
            pending = probe.upgrade_pending()
        finally:
            probe.close()
        if not pending:
            return None
        shown = "; ".join(pending[:6]) + (f"; and {len(pending) - 6} more" if len(pending) > 6 else "")
        return (
            f"refused ({label}): {_printable(db)} was written by an older release, and the first "
            f"writable open upgrades the file ({shown}). --dry-run changes nothing, so it does not "
            "open such a file. Nothing was changed. A merge without --dry-run, or any command "
            "that writes to this vault, upgrades it; after that the dry run works."
        )

    if args.dry_run:
        refusal = older_file("target", args.target, None, "")
        if refusal:
            print(refusal, file=sys.stderr)
            return 2
    try:
        target = open_vault(args.target)
    except (ConfigError, EncryptionRequiredError, FipsRequiredError, ValueError, PermissionError) as exc:
        print(f"refused (target): {cli_refusal_text(exc)}", file=sys.stderr)
        return 2
    if args.dry_run:
        # Asked while the target is open for writing: when the source is refused, closing the target
        # removes the -wal and -shm files the read-only look at the target left beside it.
        try:
            refusal = older_file("source", args.source, source_env, source_hint)
        except BaseException:
            target.close()
            raise
        if refusal:
            target.close()
            print(refusal, file=sys.stderr)
            return 2
    try:
        source = open_vault(args.source, env=source_env)
    except (ConfigError, EncryptionRequiredError, FipsRequiredError, ValueError, PermissionError, OSError) as exc:
        target.close()
        print(f"refused (source): {cli_refusal_text(exc)}{source_hint}", file=sys.stderr)
        return 2
    try:
        if not args.dry_run and not args.yes:
            # After both vaults opened, so the question names vaults this command can write to.
            both = " and from the target into the source" if args.bidirectional else ""
            print(
                f"target {_printable(target.db_path)}  source {_printable(source.db_path)}\n"
                f"This writes the source's entries into the target{both}. --dry-run shows what would change.",
                file=sys.stderr,
            )
            if not _confirmed("Type yes to merge (Enter alone cancels): "):
                print("refused: not confirmed; nothing was changed", file=sys.stderr)
                return 2
        author = re.sub(r"[^A-Za-z0-9._:@-]", "_", account_identity())[:128] or "operator"
        if args.bidirectional:
            rep_t, rep_s = merge_vaults(
                target, source, scope=args.scope, author_id=author, origin="user",
                dry_run=args.dry_run, redaction_signing_key=key_bytes,
            )
            print(json.dumps({"target": rep_t, "source": rep_s}, indent=2, sort_keys=True))
        else:
            rep = target.merge_from(
                source, scope=args.scope, author_id=author, origin="user",
                dry_run=args.dry_run, redaction_signing_key=key_bytes,
            )
            print(json.dumps(rep, indent=2, sort_keys=True))
    except (ValueError, PermissionError, OSError) as exc:
        print(f"refused: {cli_refusal_text(exc)}", file=sys.stderr)
        return 2
    finally:
        target.close()
        source.close()
    return 0


def _conflicts(args: argparse.Namespace) -> int:
    """Inspect or resolve open merge conflicts in a Kibisis vault."""
    import re

    if args.resolve:
        # Before the vault is opened: a resolution without a terminal touches nothing.
        try:
            require_terminal("conflicts --resolve")
        except NotInteractive as exc:
            print(f"refused: {exc} (conflict resolution is run by a person at a terminal)", file=sys.stderr)
            return 3
    refusal = _missing_vault(args.db)
    if refusal:
        print(refusal, file=sys.stderr)
        return 2
    try:
        # Listing reads only: a read-only handle, so a file an older release wrote is not upgraded by
        # a command that only prints. --resolve writes, and opens the vault as every writer does.
        vault = open_vault(args.db, read_only=not args.resolve)
    except (ConfigError, EncryptionRequiredError, FipsRequiredError, ValueError, PermissionError, OSError) as exc:
        print(f"refused: {cli_refusal_text(exc)}", file=sys.stderr)
        return 2
    try:
        if args.resolve:
            if not args.yes:
                named = [c for c in vault.list_merge_conflicts(status=None) if c["conflict_id"] == args.resolve]
                where = f" on {named[0]['scope']}/{named[0]['category']}:{named[0]['key']}" if named else ""
                print(f"vault {_printable(vault.db_path)}", file=sys.stderr)
                question = (
                    f"Type yes to resolve conflict {_printable(args.resolve)}{_printable(where)} "
                    f"with {args.decision} (Enter alone cancels): "
                )
                if not _confirmed(question):
                    print("refused: not confirmed; nothing was changed", file=sys.stderr)
                    return 2
            author = re.sub(r"[^A-Za-z0-9._:@-]", "_", account_identity())[:128] or "operator"
            res = vault.resolve_merge_conflict(
                args.resolve,
                decision=args.decision,
                author_id=author,
                origin="user",
                merged_content=args.merged_content,
                note=args.note,
            )
            print(json.dumps(res, indent=2, sort_keys=True))
        else:
            items = vault.list_merge_conflicts(status=None if args.all else "open", scope=args.scope)
            if not args.show_content:
                items = [_without_confidential_content(item) for item in items]
            print(json.dumps(items, indent=2, sort_keys=True))
    except (ValueError, PermissionError) as exc:
        print(f"refused: {cli_refusal_text(exc)}", file=sys.stderr)
        return 2
    finally:
        vault.close()
    return 0


def _tui(args: argparse.Namespace) -> int:
    """Start the curses operator screen (stdlib only) for the housekeeping only a person does."""
    try:
        require_terminal("tui")
    except NotInteractive as exc:
        print(f"refused: {exc} (tui is run by a person at a terminal)", file=sys.stderr)
        return 3
    try:
        from . import tui
    except ImportError as exc:  # no curses module on this platform
        print(f"refused: tui cannot run here: {exc}", file=sys.stderr)
        return 2
    try:
        # stdout and the terminal type, before the vault is opened: a redirected or unusable
        # terminal gets one line and the vault file is not touched.
        tui.require_terminal("tui")
    except NotInteractive as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 2
    refusal = _missing_vault(args.db)
    if refusal:
        print(refusal, file=sys.stderr)
        return 2
    vault = None
    try:
        try:
            # A person at a terminal recording verdicts: the quorum is pinned, as for the review commands.
            vault = open_vault(args.db, pin_quorum=True)
        except (ConfigError, EncryptionRequiredError, FipsRequiredError, ValueError, PermissionError) as exc:
            print(f"refused: {cli_refusal_text(exc)}", file=sys.stderr)
            return 2
        try:
            return tui.run_tui(vault, scope=args.scope)
        except NotInteractive as exc:
            print(f"refused: {exc}", file=sys.stderr)
            return 2
    except KeyboardInterrupt:
        # Ctrl-C, or SIGINT from elsewhere. curses.wrapper has put the terminal back by the time the
        # interrupt arrives here; each action of the screen is one transaction, so nothing is half
        # written. No traceback: 130 is the exit status a shell reports for a command ended by SIGINT.
        return 130
    finally:
        if vault is not None:
            vault.close()


def _verify(args: argparse.Namespace) -> int:
    """Check the audit journal of a vault, read-only. Exit 0 when it verifies, 1 when it does not,
    2 when the vault cannot be opened, or the key file cannot be read or is not a public key."""
    path = args.db or default_db_path()
    if not os.path.isfile(path):
        print(f"error: no vault at {path}", file=sys.stderr)
        return 2
    redaction_pubkey = None
    if args.redaction_pubkey:
        try:
            # Parsed as soon as it is read: a file that is not a public key this code verifies with is
            # refused here, also when the vault holds no co-signed record the key would be used on.
            redaction_pubkey = _read_redaction_pubkey(args.redaction_pubkey)
        except OSError as exc:
            print(f"refused: cannot read the public key file: {type(exc).__name__}", file=sys.stderr)
            return 2
        except ValueError as exc:
            print(f"refused: {exc}", file=sys.stderr)
            return 2
    try:
        vault = open_vault(path, read_only=True)
    except Exception as exc:  # wrong or missing passphrase, not a vault, a refused integrity check
        print(f"refused: {cli_refusal_text(exc)}", file=sys.stderr)
        return 2
    try:
        valid = bool(vault.verify_audit_chain(redaction_pubkey=redaction_pubkey))
        problem = None if valid else str(vault.last_chain_error or "the journal does not verify")
    finally:
        vault.close()
    print(json.dumps({"journal_valid": valid, "error": problem}, sort_keys=True))
    return 0 if valid else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m kibisis")
    sub = parser.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("admit", help="promote a candidate entry to verified (a person's action)")
    a.add_argument(
        "--db", default=None, help=_DB_HELP,
    )
    a.add_argument("--category", required=True)
    a.add_argument("--key", required=True)
    a.add_argument(
        "--scope", default=None,
        help="scope (default: as for the MCP server: $KIBISIS_SCOPE, else the git project, else 'default')",
    )
    a.add_argument("--by", required=True, choices=ORIGINS, help="who is reviewing; only 'user' can admit")
    a.add_argument(
        "--reviewer", default=None,
        help="label recorded with the review; the quorum counts the operating-system account, not this",
    )
    a.add_argument("--note", default=None)
    a.add_argument(
        "--adopt-keyless", action="store_true",
        help=(
            "at the open, before this admission runs: adopt the entries of a vault file that has no salt (written "
            "without a passphrase) into this keyed vault, each stored as a model-origin candidate; a keyed vault "
            "whose records were removed looks the same, so the open is refused without the flag. The adoption is "
            "written even when the admission itself is then refused"
        ),
    )
    a.set_defaults(func=_admit)

    e = sub.add_parser("okf-export", help="write allowlisted vault rows as an OKF v0.2 bundle (reads the vault only)")
    e.add_argument("--profile", required=True, help="export profile (JSON, kibisis.okf_export_profile/1)")
    e.add_argument("--out", required=True, help="bundle directory: absent, empty, or a bundle okf-export wrote")
    e.add_argument("--db", default=None, help=_DB_HELP)
    e.add_argument("--at", default=None, help="ISO date or datetime for the log entry (default: today, UTC)")
    g = e.add_mutually_exclusive_group(required=True)
    g.add_argument("--gate-cmd", default=None,
                   help="command run over the staged files (paths appended); non-zero aborts the bundle. Its "
                        "stdout is summarised (line count, exit status); --gate-verbose copies it to stderr")
    e.add_argument("--gate-verbose", action="store_true",
                   help="copy the gate command's stdout to stderr (it may quote vault content)")
    g.add_argument("--ungated", action="store_true", help="write without a content gate (synthetic fixtures only)")
    e.set_defaults(func=_okf_export)

    c = sub.add_parser("okf-check", help="check a bundle against the OKF v0.2 producer MUSTs")
    c.add_argument("bundle", help="bundle directory")
    c.add_argument("--json", action="store_true", help="print the result as JSON")
    c.set_defaults(func=_okf_check)

    i = sub.add_parser("okf-import", help="diff an OKF v0.2 bundle into the vault as model-origin candidates")
    i.add_argument("--bundle", required=True, help="bundle directory to read")
    i.add_argument("--db", default=None, help=_DB_HELP)
    i.add_argument("--profile", default=None,
                   help="allowlist (export profile JSON); default: scope default, the four P13 categories")
    i.add_argument("--dry-run", action="store_true", help="report what would change and write nothing")
    i.set_defaults(func=_okf_import)

    s = sub.add_parser("aml-serve", help="run the Agent Memory Leaderboard (AML) Add/Search HTTP adapter",
                       description="Serve the AML Add/Search contract over per-user Kibisis vaults. The Memory "
                                   "System Key comes from KIBISIS_AML_KEY_SHA256, KIBISIS_AML_KEY_FILE or "
                                   "KIBISIS_AML_KEY; the vault key from KIBISIS_PASSPHRASE_FILE or KIBISIS_PASSPHRASE.")
    s.add_argument("--host", default="127.0.0.1",
                   help="bind host (default: 127.0.0.1, this machine only; pass 0.0.0.0 to listen on every interface)")
    s.add_argument("--port", type=int, default=8080, help="bind port (default: 8080)")
    s.add_argument("--data-dir", default=os.environ.get("KIBISIS_AML_DATA_DIR", "aml-data"),
                   help="directory for the per-user vaults (default: $KIBISIS_AML_DATA_DIR or ./aml-data)")
    s.add_argument("--key-sha256", default=None, help="hex SHA-256 of the Memory System Key (not the key itself)")
    s.add_argument("--plaintext", action="store_true", help="store vaults unencrypted (no vault key needed)")
    s.add_argument("--candidates", type=int, default=200, help="BM25 hits fetched per search (default: 200)")
    s.add_argument("--context-before", type=int, default=1,
                   help="earlier messages of the same Add request shown before each hit (default: 1)")
    s.add_argument("--max-inflight", type=int, default=32,
                   help="requests processed at once (body read plus Add/Search); more get 429 (default: 32). "
                        "Connections are bounded by --max-connections and --socket-timeout, not by this")
    s.add_argument("--max-open-vaults", type=int, default=64, help="per-user vaults kept open (default: 64)")
    s.add_argument("--max-connections", type=int, default=256,
                   help="connections (handler threads) accepted at once; more get 503 and are closed (default: 256)")
    s.add_argument("--socket-timeout", type=float, default=30.0,
                   help="seconds an idle or stalled connection is kept before it is closed (default: 30)")
    s.add_argument("--retention-days", type=float, default=28.0,
                   help="delete vaults not used (no Add or Search) for this many days; 0 keeps them (default: 28)")
    s.add_argument("--word-forms", action="store_true",
                   help="expand search terms to Porter-stem word forms (default: off)")
    s.add_argument("--resolve-dates", action="store_true",
                   help="annotate relative date expressions against each message's UTC date at search time (default: off)")
    s.add_argument("--fill-tokens", type=int, default=0,
                   help="target token budget to fill by expanding matched chunks and backfilling remaining chunks; "
                        "0 disables window fill (default: 0)")
    s.add_argument("--dense", default=None, metavar="MODEL",
                   help="optional local fastembed model name (e.g. BAAI/bge-small-en-v1.5) for hybrid dense+BM25 "
                        "retrieval; requires kibisis[dense] (default: off)")
    s.add_argument("--dense-fusion", choices=("rrf", "weighted"), default="rrf",
                   help="how BM25 and dense scores combine when --dense is set (default: rrf)")
    s.add_argument("--dense-weight", type=float, default=1.0,
                   help="weight on the dense leg when --dense is set (default: 1.0)")
    s.add_argument("--dense-cache-dir", default=None, metavar="DIR",
                   help="directory for the SQLite embedding cache when --dense is set "
                        "(default: <data-dir>/_dense_cache)")
    s.set_defaults(func=_aml_serve)

    h = sub.add_parser("mcp-http-serve", help="serve the MCP tools over Streamable HTTP for a vault members share",
                       description="Serve one vault and one scope to several members' agents over HTTP (POST /mcp). "
                                   "Members authenticate with bearer tokens whose SHA-256 digests are listed in "
                                   "--members; each member's writes are attributed to mcp-agent:<name>.")
    h.add_argument("--members", required=True, help='JSON file {"members": {"<name>": "<hex sha256 of token>"}}')
    h.add_argument("--db", default=None, help=_DB_HELP)
    h.add_argument("--scope", default=None, help="the one scope served (default: $KIBISIS_SCOPE, else 'team')")
    h.add_argument("--host", default="127.0.0.1",
                   help="bind host (default: 127.0.0.1; pass 0.0.0.0 to listen on every interface)")
    h.add_argument("--port", type=int, default=8080, help="bind port (default: 8080)")
    h.add_argument("--allow-origin", action="append", default=None,
                   help="a browser Origin to accept (repeatable); requests with any other Origin get 403")
    h.add_argument("--max-body-bytes", type=int, default=1 << 20, help="largest request body (default: 1 MiB)")
    h.add_argument("--max-batch-size", type=int, default=32, help="largest JSON-RPC batch array (default: 32)")
    h.add_argument("--max-inflight", type=int, default=32, help="concurrent requests processed at once (default: 32)")
    h.add_argument("--socket-timeout", type=float, default=30.0, help="idle connection timeout, seconds (default: 30)")
    h.add_argument("--plaintext", action="store_true", help="serve a vault that is not encrypted at rest")
    h.set_defaults(func=_mcp_http_serve)

    t = sub.add_parser("mcp-http-token", help="print a new member token and its members.json line")
    t.add_argument("name", help="member name (lowercase)")
    t.set_defaults(func=_mcp_http_token)

    sp = sub.add_parser(
        "spill-purge",
        help="remove values from every store in the vault file and write an evidence record (a person runs it)",
    )
    sp.add_argument("--db", default=None, help="vault file (default: the configured vault)")
    sp.add_argument("--incident", required=True, help="incident id: letters, digits, '.', '_' or '-'")
    sp.add_argument("--scope", default=None, help="scope of the --entry names (default: the configured scope)")
    sp.add_argument(
        "--entry", nargs=2, action="append", metavar=("CATEGORY", "KEY"),
        help="purge the value this entry holds, wherever it is stored; repeatable",
    )
    sp.add_argument("--value", type=int, default=0, metavar="N", help="prompt for N values to purge (not echoed)")
    sp.add_argument(
        "--pattern", action="store_true",
        help="prompt for a search pattern (not echoed); every entry that contains it is purged",
    )
    sp.add_argument(
        "--rekey", action="store_true",
        help="rotate the page key after the scrub; the key file is updated once the vault is under the new key",
    )
    sp.add_argument(
        "--new-keyfile", default=None, metavar="PATH",
        help="with --rekey: write the new key to a new key file at PATH instead of updating the current one",
    )
    sp.add_argument(
        "--dense-cache", action="append", metavar="PATH",
        help="a dense vector cache file to remove the values' vectors from; repeatable",
    )
    sp.add_argument(
        "--no-redact-journal", action="store_true",
        help="retain matching clear-text journal fields instead of redacting them under format 4 / audit_redactions",
    )
    sp.add_argument(
        "--redaction-key", default=None, metavar="PATH",
        help="optional PEM private key (ECDSA P-384 or Ed25519) to co-sign legacy format 1-3 redaction records",
    )
    sp.add_argument("--evidence", required=True, metavar="PATH", help="where to write the evidence record (JSON)")
    sp.set_defaults(func=_spill_purge)

    rj = sub.add_parser(
        "redact-journal",
        help="redact sensitive audit_journal rows while preserving hash-chain verification (a person runs it)",
    )
    rj.add_argument("--db", default=None, help="vault file (default: the configured vault)")
    rj.add_argument("--incident", required=True, help="incident id: letters, digits, '.', '_' or '-'")
    rj.add_argument("--sequence", type=int, action="append", required=True, help="journal sequence number (repeatable)")
    rj.add_argument("--cause", default="manual_redaction", help="short cause string stored in journal_redaction metadata")
    rj.add_argument(
        "--redaction-key", default=None, metavar="PATH",
        help="optional PEM private key (ECDSA P-384 or Ed25519) to co-sign legacy format 1-3 redaction records",
    )
    rj.set_defaults(func=_redact_journal)

    mg = sub.add_parser(
        "merge",
        help="symmetric 3-way merge of two diverged vaults (a person runs it)",
    )
    mg.add_argument("--target", required=True, help="target vault SQLite path")
    mg.add_argument("--source", required=True, help="source/peer vault SQLite path")
    mg.add_argument("--bidirectional", action="store_true", help="merge symmetrically in both directions")
    mg.add_argument("--scope", default=None, help="optional scope filter (default: all scopes)")
    mg.add_argument("--dry-run", action="store_true", help="preview merge actions and conflicts without writing")
    mg.add_argument(
        "--yes", action="store_true",
        help="do not ask before writing (the command still needs a terminal)",
    )
    mg.add_argument(
        "--source-passphrase-file", default=None, metavar="PATH",
        help="key file of the source vault when it has its own passphrase "
             f"(default: ${ENV_SOURCE_PASSPHRASE_FILE}, else the target's key)",
    )
    mg.add_argument(
        "--redaction-key", default=None, metavar="PATH",
        help="optional PEM private key for co-signing legacy format 1-3 redactions triggered by spill propagation",
    )
    for option in ("--source-passphrase", "--target-passphrase", "--passphrase"):
        # Registered only to be refused with a fixed text (see _RefusePassphraseOption); not listed in
        # the help, which names the key-file option.
        mg.add_argument(
            option, action=_RefusePassphraseOption, nargs=argparse.REMAINDER, default=argparse.SUPPRESS,
            help=argparse.SUPPRESS,
        )
    mg.set_defaults(func=_merge)

    cf = sub.add_parser("conflicts", help="list or resolve open R8 merge conflicts")
    cf.add_argument("--db", default=None, help="vault file (default: the configured vault)")
    cf.add_argument("--scope", default=None, help="optional scope filter")
    cf.add_argument("--all", action="store_true", help="include resolved conflicts too")
    cf.add_argument(
        "--show-content", action="store_true",
        help="when listing: print the content of conflicts labelled sensitivity=confidential too "
             "(without it that content is replaced by a note, as on the operator screen)",
    )
    cf.add_argument("--resolve", default=None, metavar="CONFLICT_ID", help="resolve the named conflict")
    cf.add_argument(
        "--decision",
        choices=("keep_local", "take_peer", "edit_merged", "reject_both"),
        default="keep_local",
        help="resolution decision (with --resolve)",
    )
    cf.add_argument("--merged-content", default=None, help="replacement text when --decision edit_merged")
    cf.add_argument("--note", default=None, help="optional human resolution note")
    cf.add_argument(
        "--yes", action="store_true",
        help="with --resolve: do not ask before writing (the command still needs a terminal)",
    )
    cf.set_defaults(func=_conflicts)

    tu = sub.add_parser(
        "tui",
        help="operator screen for the review queue, merge conflicts and journal redaction (a person runs it)",
    )
    tu.add_argument("--db", default=None, help="vault file (default: the configured vault)")
    tu.add_argument("--scope", default=None, help="optional scope filter")
    tu.set_defaults(func=_tui)

    vf = sub.add_parser(
        "verify",
        help="check the audit journal: every link, every row's hash, the signed head and the redaction records "
             "(read-only; SQLite may leave a -wal and a -shm file beside a vault in WAL mode)",
        description="Check the audit journal of a vault: every link, every row's hash, the signed head and "
                    "the redaction records. The vault is opened read-only and the vault file is not changed. "
                    "SQLite may create an empty -wal file and a -shm file beside a vault in WAL mode and "
                    "leave them there; the next command that writes to the vault removes them.",
    )
    vf.add_argument("--db", default=None, help="vault file (default: the configured vault)")
    vf.add_argument(
        "--redaction-pubkey", default=None, metavar="PATH",
        help="PEM public key (ECDSA P-384 or Ed25519) that co-signed the redaction records of format 1-3 rows; "
             "it must be the key the vault pinned at its first co-signed redaction",
    )
    vf.set_defaults(func=_verify)

    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
