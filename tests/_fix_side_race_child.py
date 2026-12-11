"""Child process of tests/test_fix_side_first_open_race.py.

Opens one vault file per round, starting each round when the parent creates the round's ``go`` file, so
that all the children open the same file at the same moment. Writes one small JSON file per round.

    python _fix_side_race_child.py <work dir> <child index> <plain|cipher|legacy> <rounds>

``legacy``: the file of each round is a copy of the 0.1.0a5 fixture (made by the parent), opened without
SQLCipher with the fixture's passphrase, so every opener has the schema and the integrity records to migrate.
"""
from __future__ import annotations

import json
import logging
import os
import sqlite3
import sys
import time

PASS = "side race passphrase (test only)"


def main(work: str, index: int, mode: str, rounds: int) -> None:
    import kibisis.vault as vault_module
    from kibisis import SQLiteMemoryVault

    logging.getLogger("kibisis").setLevel(logging.ERROR)
    passphrase = PASS
    if mode == "legacy":
        sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures"))
        from make_legacy_vault import PASSPHRASE as passphrase  # the fixture's throwaway test string
    if mode in ("plain", "legacy"):  # the suite's plain_file fixture: no SQLCipher driver
        vault_module.sqlcipher3 = sqlite3
        vault_module._sqlcipher_available = lambda: False
        os.environ["KIBISIS_ALLOW_PLAINTEXT"] = "1"
    stop = os.path.join(work, "stop")
    open(os.path.join(work, f"ready-{index}"), "w").close()
    for number in range(rounds):
        go = os.path.join(work, f"go-{number}")
        while not os.path.exists(go):
            if os.path.exists(stop):
                return
            time.sleep(0.0005)
        started = time.monotonic()
        try:
            vault = SQLiteMemoryVault(os.path.join(work, f"v-{number}.sqlite"), passphrase=passphrase, auto_gate=False)
            vault.close()
            outcome = "ok"
        except BaseException as error:  # reported to the parent, which decides
            outcome = f"{type(error).__name__}: {error}"[:400]
        result = {"round": number, "child": index, "outcome": outcome, "seconds": time.monotonic() - started}
        temp = os.path.join(work, f"tmp-{number}-{index}")
        with open(temp, "w", encoding="utf-8") as handle:
            json.dump(result, handle)
        os.replace(temp, os.path.join(work, f"done-{number}-{index}"))


if __name__ == "__main__":
    main(sys.argv[1], int(sys.argv[2]), sys.argv[3], int(sys.argv[4]))
