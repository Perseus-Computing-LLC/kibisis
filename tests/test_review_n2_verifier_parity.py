"""Review N2 (commit af4b22e): Format 4 commitments and Rust/Python verifier parity (checklist items 2, 3, 7).

TEST CONVENTION: a finding test ASSERTS THE CORRECT/SECURE BEHAVIOUR and is marked
``@pytest.mark.xfail(strict=True, reason="<finding id>")`` while the defect exists, so this file is green
now and turns red the day the defect is fixed. Beside each finding test is a positive control (a plain
passing test showing the fixture works and the neighbouring correct behaviour holds). Checks that hold
are plain tests named ``test_pass_*``. Review only: nothing under src/ or bindings/ is changed.

Journals here are lists of row dicts, hashed with the crate's own functions under a throwaway key, and
run through BOTH ``kibisis_native.verify_chain`` and the Python ``ChainVerifier`` fed the way
``SQLiteMemoryVault.verify_audit_chain`` feeds it (``json.loads`` of ``metadata_json``, ``bool(redacted)``).
Whole-second timestamps are used because the binding refuses fractional ones (see N2-11).
"""

import hashlib
import json

import pytest

import kibisis_native as N
from kibisis import _vault_audit as A
from kibisis.models import AuditEvent

KEY = bytes(range(32))  # throwaway test key
GENESIS = "0" * 64
T0 = 1765000000


def _salt(i):
    return hashlib.sha256(b"review-n2 salt %d" % i).hexdigest()


def v4row(seq, prev, action="put", category="cat", key="k", scope="default", value_sha256=None, author="op",
          meta_text='{"version":1}'):
    s = _salt(seq)
    value_sha256 = hashlib.sha256(b"v%d" % seq).hexdigest() if value_sha256 is None else value_sha256
    loc = N.locator_commitment_v4(s, scope, category, key)
    val = N.value_commitment_v4(s, value_sha256)
    met = N.meta_commitment_v4(s, meta_text)
    ts = float(T0 + seq)
    eh = N.event_hash_v4(seq, ts, action, scope, loc, val, prev, author, met)
    return dict(sequence=seq, timestamp=ts, action=action, category=category, key=key, scope=scope,
                value_sha256=value_sha256, prev_hash=prev, event_hash=eh, author_id=author, metadata_json=meta_text,
                format=4, commitment_salt=s, locator_commitment=loc, value_commitment=val, meta_commitment=met,
                redacted=0)


def v3row(seq, prev, meta_text='{"version":1}'):
    value_sha256 = hashlib.sha256(b"v%d" % seq).hexdigest()
    ts = float(T0 + seq)
    eh = N.event_hash_v3(seq, ts, "put", "cat", "k", "default", value_sha256, prev, "op", meta_text)
    return dict(sequence=seq, timestamp=ts, action="put", category="cat", key="k", scope="default",
                value_sha256=value_sha256, prev_hash=prev, event_hash=eh, author_id="op", metadata_json=meta_text,
                format=3, commitment_salt=None, locator_commitment=None, value_commitment=None, meta_commitment=None,
                redacted=0)


def redaction_event(meta=None, text=None, action="journal_redaction"):
    if text is None:
        text = json.dumps(meta, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return lambda s, p: v4row(s, p, action=action, category="_redaction", key="INC", scope="_audit", value_sha256="",
                              meta_text=text)


def chain(makers):
    rows, prev = [], GENESIS
    for i, make in enumerate(makers, 1):
        row = make(i, prev)
        rows.append(row)
        prev = row["event_hash"]
    return rows


def blank(row):
    """What a redaction (or a writer to the file) does to a row."""
    row.update(category="", key="", value_sha256="", metadata_json="{}", commitment_salt=None, redacted=1)
    return row


def head_of(rows):
    last = rows[-1]
    return dict(sequence=last["sequence"], event_hash=last["event_hash"],
                mac=N.head_mac_v1(KEY, last["sequence"], last["event_hash"]))


def native_accepts(rows):
    """True/False, or the exception the binding raised."""
    try:
        return N.verify_chain(rows, head_of(rows), KEY, True) is None
    except Exception as exc:  # noqa: BLE001 - the kind of failure is what is reported
        return exc


def python_accepts(rows, floor=3):
    try:
        verifier = A.ChainVerifier(KEY, format_floor=floor, head_required=True)
        for r in rows:
            try:
                metadata = json.loads(r["metadata_json"])
                if not isinstance(metadata, dict):
                    raise ValueError("metadata is not a JSON object")
            except (TypeError, ValueError):
                return False
            ev = AuditEvent(
                sequence=r["sequence"], timestamp=r["timestamp"], action=r["action"], category=r["category"],
                key=r["key"], scope=r["scope"], value_sha256=r["value_sha256"], prev_hash=r["prev_hash"],
                event_hash=r["event_hash"], author_id=r["author_id"], metadata=metadata, format=r["format"],
                commitment_salt=r["commitment_salt"], locator_commitment=r["locator_commitment"],
                value_commitment=r["value_commitment"], meta_commitment=r["meta_commitment"],
                redacted=bool(r["redacted"]),
            )
            if not verifier.feed(ev, metadata_text=r["metadata_json"]):  # the stored text, as verify_audit_chain gives it
                return False
        return bool(verifier.finish(head_of(rows)))
    except Exception as exc:  # noqa: BLE001
        return exc


def covered_journal(meta=None, text=None, action="journal_redaction"):
    """Row 1 redacted, row 2 clear, row 3 the event that should cover row 1."""
    if meta is None and text is None:
        meta = {"cause": "manual_redaction", "incident_id": "INC", "legacy_sequences": [], "redacted_sequences": [1]}
    rows = chain([v4row, v4row, redaction_event(meta, text, action)])
    blank(rows[0])
    return rows


# --- fixture controls ------------------------------------------------------------------------------------


def test_pass_control_both_verifiers_accept_a_clean_and_a_properly_redacted_journal():
    """Positive control for every test below (convention: see module docstring)."""
    clean = chain([v4row, v4row])
    assert native_accepts(clean) is True and python_accepts(clean) is True
    covered = covered_journal()
    assert native_accepts(covered) is True and python_accepts(covered) is True
    mixed = chain([v3row, v3row, v4row, v4row])
    assert native_accepts(mixed) is True and python_accepts(mixed) is True


# --- item 2: commitments -----------------------------------------------------------------------------------

AWKWARD = ["", "a", "é", "e\u0301", "\u2028", "😀", "\x00", "a\x00b", "\x1f", "\x7f", "\\", '"', "\n\r\t\b\f", "/",
           '","', "null", "\ufeff", "x" * 70000]


def _py_commit(domain, salt, payload):
    return hashlib.sha256(domain + bytes.fromhex(salt) + b"\x00" + payload).hexdigest()


def test_pass_commitments_match_the_documented_bytes_on_awkward_text():
    """PASS (item 2): the crate's commitments equal SHA-256(domain || salt || 0x00 || payload) with the locator
    as a compact JSON array, for non-ASCII, NUL, control characters, quotes and a 70 kB string (convention:
    module docstring)."""
    s = _salt(1)
    for text in AWKWARD:
        loc = json.dumps([text, "c", text], separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        assert N.locator_commitment_v4(s, text, "c", text) == _py_commit(A._LOCATOR_COMMIT_DOMAIN, s, loc)
        assert N.value_commitment_v4(s, text) == _py_commit(A._VALUE_COMMIT_DOMAIN, s, text.encode("utf-8"))
        assert N.meta_commitment_v4(s, text) == _py_commit(A._META_COMMIT_DOMAIN, s, text.encode("utf-8"))
        body = json.dumps([7, 3, "h" * 64, text, text], separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        assert bytes(N.redaction_payload_v1(7, 3, "h" * 64, text, text)) == A._REDACTION_MAC_DOMAIN + body


def test_pass_commitments_are_injective_and_domain_separated():
    """PASS (item 2): moving a separator between scope/category/key, or reusing one payload under another
    commitment, changes the digest; the three domains and the redaction/head MAC domains are distinct and none
    is a prefix of another (convention: module docstring)."""
    s = _salt(1)
    shifted = [("a", "b", "c"), ("a,b", "", "c"), ("a", "b,c", ""), ('a","b', "c", ""), ("a", 'b","c', ""),
               ("", "a", 'b","c'), ("a\x00b", "c", ""), ("a", "\x00b", "c"), ("ab", "", "c"), ("a", "", "bc")]
    assert len({N.locator_commitment_v4(s, *t) for t in shifted}) == len(shifted)
    same = '["a","b","c"]'
    assert len({N.locator_commitment_v4(s, "a", "b", "c"), N.value_commitment_v4(s, same),
                N.meta_commitment_v4(s, same)}) == 3
    domains = [A._LOCATOR_COMMIT_DOMAIN, A._VALUE_COMMIT_DOMAIN, A._META_COMMIT_DOMAIN, A._REDACTION_MAC_DOMAIN]
    assert len(set(domains)) == 4
    assert not any(a != b and a.startswith(b) for a in domains for b in domains)
    assert N.redaction_payload_v1(1, 23, "h", "i", "a") != N.redaction_payload_v1(12, 3, "h", "i", "a")
    assert N.redaction_payload_v1(1, 3, "h", 'i","a', "") != N.redaction_payload_v1(1, 3, "h", "i", 'a","')
    assert N.redaction_mac_v1(KEY, 1, 3, "h" * 64, "i", "a") != N.head_mac_v1(KEY, 1, "h" * 64)
    assert N.meta_commitment_v4(s, None) == N.meta_commitment_v4(s, "{}") != N.meta_commitment_v4(s, "")


def test_pass_salt_decoder_refuses_non_canonical_salts_in_the_crate():
    """PASS (item 2): uppercase, short, long, spaced and non-hex salts are refused by the crate, so one salt
    has one spelling (convention: module docstring)."""
    good = _salt(1)
    for bad in (good.upper(), good[:-2], good + "ab", " " + good[:-1], "zz" * 32, "", good[:62] + "AB"):
        with pytest.raises(ValueError):
            N.locator_commitment_v4(bad, "s", "c", "k")
    with pytest.raises(UnicodeEncodeError):
        N.locator_commitment_v4(good, "\ud800", "c", "k")  # a lone surrogate is refused, not replaced


def test_pass_control_n2_10_the_fallback_commitment_matches_the_crate_on_a_canonical_salt():
    """Positive control for the N2-10 salt test: the pure-Python fallback gives the crate's bytes."""
    good = _salt(1)
    assert A._salted_commitment_py(A._VALUE_COMMIT_DOMAIN, good, b"abc") == N.value_commitment_v4(good, "abc")


@pytest.mark.parametrize("spelling", ["upper", "spaced"])
def test_finding_n2_10_python_fallback_commitment_takes_non_canonical_salts(spelling):
    """N2-10 (Low): the pure-Python commitment used when the native module lacks the format 4 functions
    decodes the salt with ``bytes.fromhex`` (``_vault_audit.py:115-119``), which takes uppercase and
    space-separated hex; the crate and the design ("64 lowercase hex chars") refuse both. Correct:
    ValueError, as in the crate. xfail(strict) while the defect exists (convention: module docstring)."""
    good = _salt(1)
    bad = good.upper() if spelling == "upper" else " ".join(good[i:i + 2] for i in range(0, 64, 2))
    with pytest.raises(ValueError):
        N.value_commitment_v4(bad, "abc")  # control inside the test: the crate refuses
    with pytest.raises(ValueError):
        A._salted_commitment_py(A._VALUE_COMMIT_DOMAIN, bad, b"abc")


def test_pass_control_author_text_is_bound_by_the_event_hash():
    """Positive control for N2-14: a different non-empty author gives a different format 4 event hash."""
    args = (5, 1765000005.0, "put", "default", "l" * 64, "v" * 64, GENESIS)
    assert N.event_hash_v4(*args, "alice", "m" * 64) != N.event_hash_v4(*args, "bob", "m" * 64)
    assert N.event_hash_v4(*args, "", "m" * 64) != N.event_hash_v4(*args, "null", "m" * 64)


@pytest.mark.xfail(strict=True, reason="N2-14")
def test_finding_n2_14_author_none_and_empty_string_hash_the_same():
    """N2-14 (Informational): an absent author and the empty-string author are one encoding in the format 4
    event hash and in the redaction payload, so NULL and '' can be swapped in a stored row or record without
    any check noticing. Correct: the two are distinct. xfail(strict) while the defect exists (convention:
    module docstring)."""
    args = (5, 1765000005.0, "put", "default", "l" * 64, "v" * 64, GENESIS)
    assert N.event_hash_v4(*args, None, "m" * 64) != N.event_hash_v4(*args, "", "m" * 64)
    assert bytes(N.redaction_payload_v1(1, 3, "h" * 64, "i", None)) != bytes(N.redaction_payload_v1(1, 3, "h" * 64, "i", ""))


# --- item 3: what a writer to the file (no key) can do to a format 4 journal --------------------------------


def _file_writer_mutations():
    """(label, rows) for edits that need no key: every one must be refused by both verifiers."""
    out = []

    def add(label, rows):
        out.append(pytest.param(rows, id=label))

    rows = chain([v4row, v4row]); blank(rows[0]); add("blank+flag, no journal_redaction event", rows)
    rows = chain([v4row, v4row]); rows[0]["redacted"] = 1; add("flag only", rows)
    rows = covered_journal(); blank(rows[1]); add("a second row blanked, event names only row 1", rows)
    rows = covered_journal(); rows[0]["redacted"] = 0; add("covered row un-flagged", rows)
    for fld, val in [("category", "x"), ("key", "x"), ("value_sha256", "x"), ("commitment_salt", _salt(1)),
                     ("commitment_salt", ""), ("metadata_json", '{"a":1}'), ("scope", "other"), ("author_id", "evil"),
                     ("timestamp", float(T0 + 99)), ("action", "tombstone"), ("locator_commitment", None),
                     ("value_commitment", ""), ("meta_commitment", None), ("format", 3), ("format", 5),
                     ("format", 255), ("format", 1)]:
        rows = covered_journal(); rows[0][fld] = val; add(f"redacted row {fld}={val!r}", rows)
    for fld, val in [("category", "x"), ("key", ""), ("value_sha256", ""), ("metadata_json", "{}"), ("scope", "x"),
                     ("commitment_salt", None), ("commitment_salt", _salt(1)), ("commitment_salt", _salt(2).upper()),
                     ("locator_commitment", ""), ("value_commitment", None), ("meta_commitment", ""),
                     ("format", 3), ("format", 5), ("action", "journal_redaction")]:
        rows = covered_journal(); rows[1][fld] = val; add(f"clear row {fld}={val!r}", rows)
    rows = covered_journal(); rows[2]["metadata_json"] = '{"redacted_sequences":[1,2]}'; blank(rows[1])
    add("journal_redaction metadata edited to name another row", rows)
    rows = chain([v3row, v3row]); rows[0]["format"] = 4; add("format 3 row relabelled 4", rows)
    rows = chain([v3row, v3row]); blank(rows[0]); add("legacy row blanked, no audit_redactions record", rows)
    rows = covered_journal(); add("last row removed, head kept", rows[:2] + [])
    return out


@pytest.mark.parametrize("rows", _file_writer_mutations())
def test_pass_file_writer_edits_of_a_format4_journal_are_refused_by_both_verifiers(rows):
    """PASS (item 3): no edit of a row, and no redaction without a covering authentic journal_redaction event,
    is accepted by either verifier (convention: module docstring)."""
    native = N.verify_chain(rows, head_of(rows), KEY, True)  # the head is re-signed: only the rows are judged
    assert native is not None, "the Rust verifier accepted the edit"
    assert python_accepts(rows) is False, "the Python verifier accepted the edit"


def test_pass_truncation_is_refused_under_the_old_head():
    """PASS (item 3): rows cut from the tail leave the signed head naming a row that is gone."""
    rows = chain([v4row, v4row, v4row])  # no redaction: the missing tail is the only thing wrong
    old_head = head_of(rows)
    assert N.verify_chain(rows[:2], old_head, KEY, True) is not None
    verifier = A.ChainVerifier(KEY, format_floor=3, head_required=True)
    for r in rows[:2]:
        verifier.feed(AuditEvent(**{**{k: v for k, v in r.items() if k != "metadata_json"},
                                    "metadata": json.loads(r["metadata_json"]), "redacted": bool(r["redacted"])}))
    assert verifier.finish(old_head) is False


@pytest.mark.parametrize("meta", [
    {"redacted_sequences": []}, {"redacted_sequences": [3]}, {"redacted_sequences": [2]},
    {"redacted_sequences": ["1"]}, {"redacted_sequences": [1.0]}, {"redacted_sequences": [-1]},
    {"redacted_sequences": [[1]]}, {"redacted_sequences": [2 ** 64 + 1]},
    {"cause": '"redacted_sequences":[1]', "incident_id": "INC", "redacted_sequences": []},
    {"incident_id": 'x"redacted_sequences":[1]', "redacted_sequences": []},
    {'a":"b': 1, "x\\": '"redacted_sequences":[1]'},
])
def test_pass_coverage_needs_the_sequence_as_a_plain_integer_in_the_event_itself(meta):
    """PASS (item 3): an event that names its own or another sequence, a string/float/negative/nested/huge
    entry, or the text ``"redacted_sequences":[1]`` inside another string value does not cover row 1, in
    either verifier (convention: module docstring)."""
    rows = covered_journal(meta)
    assert native_accepts(rows) is False
    assert python_accepts(rows) is False


def test_pass_other_actions_and_earlier_events_do_not_cover():
    """PASS (item 3): ``redacted_sequences`` on an event with another action, on a look-alike action, or on a
    journal_redaction event that comes BEFORE the row it names, covers nothing (convention: module docstring)."""
    for action in ("put", "journal_redaction ", "JOURNAL_REDACTION"):
        rows = covered_journal(action=action)
        assert native_accepts(rows) is False and python_accepts(rows) is False
    rows = chain([redaction_event({"redacted_sequences": [2]}), v4row]); blank(rows[1])
    assert native_accepts(rows) is False and python_accepts(rows) is False


def test_pass_redacted_flag_spellings_agree_for_integers():
    """PASS (item 3): redacted = 1, True, 2 and -1 are all 'redacted' to both verifiers (convention: module
    docstring). Text and float spellings are a type error in the binding only: N2-11."""
    for value in (1, True, 2, -1):
        rows = covered_journal(); rows[0]["redacted"] = value
        assert native_accepts(rows) is True and python_accepts(rows) is True
    for value in (0, False, None):
        rows = covered_journal(); rows[0]["redacted"] = value
        assert native_accepts(rows) is False and python_accepts(rows) is False


# --- N2-10: the Python verifier is laxer than the crate -----------------------------------------------------

LAX_METADATA_TEXT = ['{"version": 1}', '{"version":1}\n', '{"version":2,"version":1}',
                     '{"hidden":"anything a file writer likes","version":0,"version":1,"hidden":null}'.replace(',"hidden":null', "")]


def test_pass_control_n2_10_the_crate_refuses_metadata_text_that_differs_from_the_commitment():
    """Positive control for N2-10: the Rust verifier refuses a clear row whose stored metadata_json is not the
    committed text, and both refuse a change of meaning."""
    for text in LAX_METADATA_TEXT[:3]:
        rows = chain([v4row, v4row]); rows[1]["metadata_json"] = text
        assert native_accepts(rows) is False
    rows = chain([v4row, v4row]); rows[1]["metadata_json"] = '{"version":2}'
    assert native_accepts(rows) is False and python_accepts(rows) is False


@pytest.mark.parametrize("text", LAX_METADATA_TEXT[:3])
def test_finding_n2_10_python_verifier_accepts_metadata_text_that_was_not_committed(text):
    """N2-10 (Low): the Python verifier re-canonicalises the PARSED metadata before checking the commitment,
    so a writer to the file can change the stored ``metadata_json`` bytes of a format 4 row (spacing, a
    trailing newline, a shadowed duplicate key carrying other data) and the row still verifies; the crate
    compares the stored text and refuses. Correct: refuse, as the crate does. xfail(strict) while the defect
    exists (convention: module docstring)."""
    rows = chain([v4row, v4row]); rows[1]["metadata_json"] = text
    assert python_accepts(rows) is False


@pytest.mark.parametrize("text", ["{ }", " {}", "{}\n"])
def test_finding_n2_10_python_verifier_accepts_a_redacted_row_whose_metadata_text_is_not_exactly_empty(text):
    """N2-10 (Low): same cause on a redacted row: the crate demands the literal ``{}``, Python accepts any
    text that parses to an empty object. Correct: refuse. xfail(strict) (convention: module docstring)."""
    rows = covered_journal(); rows[0]["metadata_json"] = text
    assert native_accepts(rows) is False  # control inside the test: the crate refuses
    assert python_accepts(rows) is False


@pytest.mark.parametrize("entries", [[True], [[1], 1]])
def test_finding_n2_10_python_verifier_counts_true_and_mixed_lists_as_coverage(entries):
    """N2-10 (Low): ``isinstance(True, int)`` makes ``"redacted_sequences":[true]`` cover row 1 in Python, and a
    list with a nested array first still covers; the crate refuses both. (Writing such an event needs the
    signing key, so this is a parity defect, not a bypass.) Correct: both refuse. xfail(strict) (convention:
    module docstring)."""
    rows = covered_journal({"redacted_sequences": entries})
    assert native_accepts(rows) is False  # control inside the test
    assert python_accepts(rows) is False


@pytest.mark.parametrize("text,covers", [
    ('{"redacted_sequences":[-1,18446744073709551616,0,1]}', True),
    ('{"redacted_sequences":[1,1.0]}', False),
    ('{"redacted_sequences":[1,1e0]}', False),
    ('{"redacted_sequences":[1,null]}', False),
    ('{"redacted_sequences":["x",1.5,-1,null,1]}', False),
    ('{"redacted_sequences":[1,"1"]}', False),
])
def test_pass_n2_11_both_verifiers_read_a_mixed_coverage_list_the_same_way(text, covers):
    """Added by the audit's integrating pass. One rule in both verifiers: integers that cannot be a
    sequence are passed over, and one element that is not an integer written as one makes the whole
    list name nothing."""
    rows = covered_journal(text=text)
    assert native_accepts(rows) is covers
    assert python_accepts(rows) is covers


# --- N2-08 (verifier half): an exception instead of a verdict ------------------------------------------------


def test_pass_control_n2_08_a_wrong_but_iterable_field_is_a_plain_refusal():
    """Positive control for N2-08: a string where the list should be is refused without an exception."""
    rows = covered_journal({"redacted_sequences": "1"})
    assert python_accepts(rows) is False and native_accepts(rows) is False


@pytest.mark.parametrize("value", [None, 5])
def test_finding_n2_08_python_verifier_raises_on_non_iterable_redacted_sequences(value):
    """N2-08 (Low): ``for seq in ev.metadata.get("redacted_sequences", ())`` raises TypeError when the field is
    null or a number, so ``verify_audit_chain`` throws instead of returning False with ``last_chain_error``.
    Correct: a refusal (the crate returns one). xfail(strict) (convention: module docstring)."""
    rows = covered_journal({"redacted_sequences": value})
    assert native_accepts(rows) is False  # control inside the test
    assert python_accepts(rows) is False  # today: a TypeError instance, not False


# --- N2-11: the crate is laxer than Python, or cannot take what the vault stores -----------------------------


def test_pass_control_n2_11_python_refuses_what_the_crate_takes():
    """Positive control for N2-11: the Python verifier refuses each journal the tests below feed the crate."""
    for meta in ({"x": {"redacted_sequences": [1]}}, {"cause": {"redacted_sequences": [1]}, "redacted_sequences": []}):
        assert python_accepts(covered_journal(meta)) is False
    for text in ('{"redacted_sequences":[+1]}', '{"redacted_sequences":[01]}', 'x"redacted_sequences":[1]',
                 '{"redacted_sequences":[1],"redacted_sequences":[]}'):
        assert python_accepts(covered_journal(text=text)) is False
    assert python_accepts(chain([v4row, v3row]), floor=4) is False
    assert python_accepts(chain([v3row, v3row]), floor=4) is False


@pytest.mark.parametrize("meta", [{"x": {"redacted_sequences": [1]}},
                                  {"cause": {"redacted_sequences": [1]}, "redacted_sequences": []}])
def test_finding_n2_11_crate_takes_redacted_sequences_from_a_nested_object(meta):
    """N2-11 (Informational, parity): ``extract_u64_array`` (src/journal.rs:487) searches the metadata TEXT for
    the first ``"redacted_sequences":`` and so reads the list out of a nested object, even when the top-level
    list is empty. Correct: only the top-level key counts (Python's rule). xfail(strict) (convention: module
    docstring)."""
    assert native_accepts(covered_journal(meta)) is False


@pytest.mark.parametrize("text", ['{"redacted_sequences":[+1]}', '{"redacted_sequences":[01]}',
                                  'x"redacted_sequences":[1]', '{"redacted_sequences":[1],"redacted_sequences":[]}'])
def test_finding_n2_11_crate_takes_coverage_from_text_that_is_not_canonical_json(text):
    """N2-11 (Informational, parity): the same text search accepts ``[+1]``, ``[01]``, text that is not JSON at
    all, and the FIRST of two duplicate keys (Python: last). Correct: refuse. xfail(strict) (convention:
    module docstring)."""
    assert native_accepts(covered_journal(text=text)) is False


def test_pass_n2_15_crate_refuses_a_format_3_row_after_a_format_4_row():
    """The half of the old floor test that was repaired (N2-15 rule in the crate): a format 3 row after a
    format 4 row is refused."""
    assert native_accepts(chain([v4row, v3row])) is False


@pytest.mark.xfail(strict=True, reason="N2-11")
def test_finding_n2_11_crate_verifier_has_no_format_floor():
    """N2-11 (Informational, parity, open): ``verify_chain`` takes no floor, so a journal of format 3 rows
    only, which a floor-4 vault refuses, is accepted by the crate. Correct: the Rust verifier can be told
    the floor and refuses. Needs a change to the crate's interface and the binding.
    xfail(strict) (convention: module docstring)."""
    assert native_accepts(chain([v3row, v3row])) is False


def test_pass_control_n2_11_whole_second_rows_are_taken_by_the_binding():
    """Positive control for the timestamp test: the same row with a whole-second timestamp verifies."""
    assert native_accepts(chain([v4row])) is True


@pytest.mark.xfail(strict=True, reason="N2-11")
def test_finding_n2_11_binding_cannot_take_a_row_with_a_fractional_timestamp():
    """N2-11 (Informational, parity): the vault stamps rows with ``time.time()`` and the hash functions take
    the float, but ``verify_chain``'s row conversion (bindings/python/src/lib.rs:225-245) refuses a timestamp
    that is not a whole number of seconds, so rows as the vault stores them cannot be given to the Rust
    verifier. Correct: the row verifies, as it does in Python. xfail(strict) (convention: module docstring)."""
    s = _salt(1)
    ts = T0 + 0.25
    loc, val, met = N.locator_commitment_v4(s, "default", "c", "k"), N.value_commitment_v4(s, "d"), N.meta_commitment_v4(s, "{}")
    row = dict(sequence=1, timestamp=ts, action="put", category="c", key="k", scope="default", value_sha256="d",
               prev_hash=GENESIS, event_hash=N.event_hash_v4(1, ts, "put", "default", loc, val, GENESIS, "op", met),
               author_id="op", metadata_json="{}", format=4, commitment_salt=s, locator_commitment=loc,
               value_commitment=val, meta_commitment=met, redacted=0)
    assert python_accepts([row]) is True  # control inside the test
    assert native_accepts([row]) is True  # today: ValueError from the binding


# --- item 7 (verifier half): order of formats ---------------------------------------------------------------


def test_pass_control_n2_15_a_floor4_vault_refuses_any_legacy_row():
    """Positive control for N2-15: with the floor at 4 (every new keyed vault) Python refuses a format 3 row."""
    assert python_accepts(chain([v4row, v3row]), floor=4) is False


def test_finding_n2_15_a_format3_row_after_a_format4_row_is_accepted_under_a_legacy_floor():
    """N2-15 (Low): an upgraded vault keeps ``journal_format_floor`` at 1-3 for good, and neither verifier
    requires formats to be non-decreasing, so format 3 rows appended AFTER format 4 rows (an older release
    writing to the vault, or anyone holding the key) verify: the journal can go back to the layout that
    cannot be redacted without a side record. Correct: once a format 4 row is seen, a lower format is refused.
    xfail(strict) (convention: module docstring)."""
    rows = chain([v3row, v4row, v3row])
    assert python_accepts(rows, floor=3) is False
    assert native_accepts(rows) is False
