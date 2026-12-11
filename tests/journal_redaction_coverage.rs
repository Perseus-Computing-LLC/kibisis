//! Which `journal_redaction` metadata covers a redacted format 4 row.
//!
//! The Python verifier reads `redacted_sequences` with a JSON parser: only the top-level key counts,
//! the last of two equal keys wins, and text that is not JSON gives no coverage. The crate used to
//! search the metadata TEXT for the first `"redacted_sequences":`, which took the list out of a
//! nested object, out of text that is not JSON, and from the first of two equal keys. These tests
//! hold the crate to the Python rules (`tests/test_review_n2_verifier_parity.py` holds the two
//! implementations against each other on the same cases).

use kibisis::journal::{
    event_hash_v4, head_mac_v1, locator_commitment_v4, meta_commitment_v4, value_commitment_v4,
    verify_chain_with, ChainError, EventFieldsV4, JournalHead, GENESIS_HASH,
};
use kibisis::AuditEvent;

const KEY: &[u8] = b"journal-redaction-coverage-test-key";
const T0: u64 = 1_800_000_000;

fn salt(n: u8) -> String {
    format!("{n:02x}").repeat(32)
}

/// Row 1: a format 4 `put`, redacted (names, digest, metadata and salt gone; commitments kept).
/// Row 2: a `journal_redaction` event whose metadata is `redaction_metadata`.
fn journal(redaction_metadata: &str) -> (Vec<AuditEvent>, JournalHead) {
    let s1 = salt(1);
    let loc1 = locator_commitment_v4(&s1, "default", "c", "k").unwrap();
    let val1 = value_commitment_v4(&s1, "d1").unwrap();
    let met1 = meta_commitment_v4(&s1, Some("{}")).unwrap();
    let hash1 = event_hash_v4(&EventFieldsV4 {
        sequence: 1,
        timestamp: T0 as f64,
        action: "put",
        scope: "default",
        locator_commitment: &loc1,
        value_commitment: &val1,
        prev_hash: GENESIS_HASH,
        author_id: Some("op"),
        meta_commitment: &met1,
    });
    let row1 = AuditEvent {
        sequence: 1,
        timestamp: T0,
        action: "put".into(),
        category: String::new(),
        key: String::new(),
        scope: "default".into(),
        value_sha256: String::new(),
        prev_hash: GENESIS_HASH.into(),
        event_hash: hash1.clone(),
        author_id: Some("op".into()),
        metadata_json: Some("{}".into()),
        format: 4,
        commitment_salt: None,
        locator_commitment: Some(loc1),
        value_commitment: Some(val1),
        meta_commitment: Some(met1),
        redacted: true,
    };
    let s2 = salt(2);
    let loc2 = locator_commitment_v4(&s2, "*", "_journal", "redaction").unwrap();
    let val2 = value_commitment_v4(&s2, "").unwrap();
    let met2 = meta_commitment_v4(&s2, Some(redaction_metadata)).unwrap();
    let hash2 = event_hash_v4(&EventFieldsV4 {
        sequence: 2,
        timestamp: (T0 + 1) as f64,
        action: "journal_redaction",
        scope: "*",
        locator_commitment: &loc2,
        value_commitment: &val2,
        prev_hash: &hash1,
        author_id: Some("op"),
        meta_commitment: &met2,
    });
    let row2 = AuditEvent {
        sequence: 2,
        timestamp: T0 + 1,
        action: "journal_redaction".into(),
        category: "_journal".into(),
        key: "redaction".into(),
        scope: "*".into(),
        value_sha256: String::new(),
        prev_hash: hash1,
        event_hash: hash2.clone(),
        author_id: Some("op".into()),
        metadata_json: Some(redaction_metadata.into()),
        format: 4,
        commitment_salt: Some(s2),
        locator_commitment: Some(loc2),
        value_commitment: Some(val2),
        meta_commitment: Some(met2),
        redacted: false,
    };
    let head = JournalHead {
        sequence: 2,
        mac: head_mac_v1(KEY, 2, &hash2),
        event_hash: hash2,
    };
    (vec![row1, row2], head)
}

fn verdict(redaction_metadata: &str) -> Result<(), ChainError> {
    let (rows, head) = journal(redaction_metadata);
    verify_chain_with(&rows, Some(&head), KEY, true)
}

#[test]
fn a_top_level_list_naming_the_row_covers_it() {
    for text in [
        r#"{"redacted_sequences":[1]}"#,
        r#"{"incident_id":"INC-1","redacted_sequences":[1],"requested_by":"op"}"#,
        r#"{ "redacted_sequences" : [ 1 , 7 ] }"#,
        r#"{"redacted_sequences":[],"redacted_sequences":[1]}"#,
        r#"{"redacted_sequences":[1]}"#,
        // integers that cannot be a sequence are passed over; the list still counts
        r#"{"a":{"b":[{"c":"]}"}]},"redacted_sequences":[-1,18446744073709551616,0,1]}"#,
    ] {
        assert_eq!(verdict(text), Ok(()), "{text}");
    }
}

#[test]
fn a_list_that_is_not_under_the_top_level_key_covers_nothing() {
    for text in [
        // inside a nested object, with and without an empty top-level list
        r#"{"x":{"redacted_sequences":[1]}}"#,
        r#"{"cause":{"redacted_sequences":[1]},"redacted_sequences":[]}"#,
        // inside an array, inside a string
        r#"{"x":[{"redacted_sequences":[1]}]}"#,
        r#"{"note":"\"redacted_sequences\":[1]"}"#,
        // the last of two equal keys wins
        r#"{"redacted_sequences":[1],"redacted_sequences":[]}"#,
        // not a list, or no integer written as an integer
        r#"{"redacted_sequences":1}"#,
        r#"{"redacted_sequences":"1"}"#,
        r#"{"redacted_sequences":[1.0]}"#,
        r#"{"redacted_sequences":["1"]}"#,
        r#"{"redacted_sequences":[[1]]}"#,
        // one element that is not an integer written as one and the whole list names nothing
        r#"{"redacted_sequences":["x",1.5,-1,null,1]}"#,
        r#"{"redacted_sequences":[true]}"#,
        r#"{"redacted_sequences":[[1],1]}"#,
        r#"{"redacted_sequences":[1,1e0]}"#,
        r#"{"redacted_sequences":[1,null]}"#,
        // a sequence that is not below the event's own
        r#"{"redacted_sequences":[2]}"#,
        r#"{}"#,
    ] {
        assert_eq!(
            verdict(text),
            Err(ChainError::UnrecordedRedaction { sequence: 1 }),
            "{text}"
        );
    }
}

#[test]
fn metadata_that_is_not_one_json_object_covers_nothing() {
    for text in [
        r#"{"redacted_sequences":[+1]}"#,
        r#"{"redacted_sequences":[01]}"#,
        r#"x"redacted_sequences":[1]"#,
        r#"{"redacted_sequences":[1]"#,
        r#"{"redacted_sequences":[1]} x"#,
        r#"{"redacted_sequences":[1,]}"#,
        r#"{"redacted_sequences":[1],}"#,
        r#"["redacted_sequences",[1]]"#,
        r#"{"redacted_sequences":[1],"x":tru}"#,
        "{\"redacted_sequences\":[1],\"x\":\"\u{1}\"}",
        r#"{"redacted_sequences":[1],"x":"\q"}"#,
    ] {
        assert_eq!(
            verdict(text),
            Err(ChainError::UnrecordedRedaction { sequence: 1 }),
            "{text}"
        );
    }
}

#[test]
fn metadata_nested_past_the_limit_covers_nothing_and_does_not_overflow_the_stack() {
    let deep = format!(
        r#"{{"redacted_sequences":[1],"x":{}{}}}"#,
        "[".repeat(100_000),
        "]".repeat(100_000)
    );
    assert_eq!(
        verdict(&deep),
        Err(ChainError::UnrecordedRedaction { sequence: 1 })
    );
}

#[test]
fn a_format_3_row_after_a_format_4_row_is_refused() {
    // The order check comes before the row's own hash, so the appended row needs no valid hash.
    let (mut rows, _) = journal(r#"{"redacted_sequences":[1]}"#);
    let prev = rows[1].event_hash.clone();
    rows.push(AuditEvent {
        sequence: 3,
        timestamp: T0 + 2,
        action: "put".into(),
        category: "c".into(),
        key: "k".into(),
        scope: "default".into(),
        value_sha256: "d3".into(),
        prev_hash: prev,
        event_hash: "0".repeat(64),
        author_id: Some("op".into()),
        metadata_json: Some("{}".into()),
        format: 3,
        commitment_salt: None,
        locator_commitment: None,
        value_commitment: None,
        meta_commitment: None,
        redacted: false,
    });
    assert_eq!(
        verify_chain_with(&rows, None, KEY, false),
        Err(ChainError::FormatOrder {
            sequence: 3,
            format: 3
        })
    );
}
