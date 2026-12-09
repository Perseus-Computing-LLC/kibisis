//! Audit journal formats 3 and 4: canonical-JSON event hashes, per-row salted commitments (format 4),
//! and an HMAC-signed chain head.
//!
//! This module is the Rust side of the layout the Python vault writes (`kibisis.vault.JOURNAL_FORMAT == 4`,
//! `_event_hash`, `_head_mac`). Both sides are checked against shared vector files
//! (`tests/fixtures/journal_format3_vectors.json` and `tests/fixtures/journal_format4_vectors.json`),
//! so they hash byte for byte alike.
//!
//! Format 3 hashes a compact JSON array containing clear-text `category`, `key`, `value_sha256`, and
//! `meta_digest`. Format 4 replaces those sensitive fields with per-row salted SHA-256 commitments:
//!
//! ```text
//! [4, sequence, "timestamp.6f", action, scope, locator_commitment, value_commitment, prev_hash, author_id or "", meta_commitment]
//! ```
//!
//! so a principal `spill_purge` can wipe `category`, `key`, `value_sha256`, `metadata_json`, and
//! `commitment_salt` while keeping the chain hash verifiable without any cleartext or unsalted
//! value digest left in `audit_journal`.
//!
//! The chain head is `HMAC-SHA256(signing_key, "kibisis audit head v1:" + "[sequence,\"event_hash\"]")`.
//! It is re-signed on every append, so removing rows from the tail, or the head itself, fails
//! [`verify_chain`]. Without a secret key the head catches accidental truncation only.

use std::collections::BTreeSet;
use std::fmt;

use crate::backend::{self, BackendError};
use crate::{sha256, AuditEvent};

/// Layout version written by this crate; rows carry it in [`AuditEvent::format`].
pub const JOURNAL_FORMAT: u8 = 4;

/// `prev_hash` of the first event.
pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Domain separator prefixed to the head MAC payload.
pub const HEAD_MAC_DOMAIN: &[u8] = b"kibisis audit head v1:";

/// Domain separator prefixed to a format 4 `(scope, category, key)` commitment.
pub const LOCATOR_COMMIT_DOMAIN: &[u8] = b"kibisis journal locator v4:";

/// Domain separator prefixed to a format 4 `value_sha256` commitment.
pub const VALUE_COMMIT_DOMAIN: &[u8] = b"kibisis journal value v4:";

/// Domain separator prefixed to a format 4 canonical `metadata_json` commitment.
pub const META_COMMIT_DOMAIN: &[u8] = b"kibisis journal meta v4:";

/// Domain separator prefixed to a signed legacy-row redaction record payload.
pub const REDACTION_MAC_DOMAIN: &[u8] = b"kibisis journal redaction v1:";

/// Canonical metadata of an event without metadata.
pub const EMPTY_METADATA_JSON: &str = "{}";

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// HMAC-SHA256 (RFC 2104) as lowercase hex.
///
/// The default build computes it over the crate's own SHA-256 and never fails. A build with the
/// `fips` feature asks the system OpenSSL, and panics if the active provider refuses the key
/// (a FIPS provider may refuse a short one); use [`try_hmac_sha256_hex`] to get that as an error.
pub fn hmac_sha256_hex(key: &[u8], message: &[u8]) -> String {
    try_hmac_sha256_hex(key, message).unwrap_or_else(|e| panic!("{e}"))
}

/// [`hmac_sha256_hex`], reporting a backend that refuses instead of panicking. Always `Ok` in
/// the default build.
pub fn try_hmac_sha256_hex(key: &[u8], message: &[u8]) -> Result<String, BackendError> {
    backend::hmac_sha256(key, message).map(|mac| hex(&mac))
}

/// Quote `s` as a JSON string literal the way Python's `json.dumps(s, ensure_ascii=False)` does.
///
/// Escapes `"` and `\`, writes U+0008/U+000C/U+000A/U+000D/U+0009 as `\b \f \n \r \t`, other code
/// points below U+0020 as `\u00xx` (lowercase hex), and everything else, including `/`, DEL and all
/// non-ASCII text, as itself.
pub fn json_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// The fields one event's hash covers.
///
/// `metadata_json` must already be canonical: compact (`,` and `:` separators, no spaces) with object keys
/// sorted by code point at every level. `None` means no metadata and hashes as `{}`. Avoid floats in
/// metadata: JSON writers differ in how they print the same double, so a float is not guaranteed to hash
/// alike across implementations.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct EventFields<'a> {
    pub sequence: u64,
    /// Seconds since the UNIX epoch; hashed as its `.6f` rendering.
    pub timestamp: f64,
    pub action: &'a str,
    pub category: &'a str,
    pub key: &'a str,
    pub scope: &'a str,
    pub value_sha256: &'a str,
    pub prev_hash: &'a str,
    pub author_id: Option<&'a str>,
    pub metadata_json: Option<&'a str>,
}

/// SHA-256 hex of the canonical metadata JSON (`{}` when `None`).
pub fn metadata_digest(metadata_json: Option<&str>) -> String {
    hex(&sha256(
        metadata_json.unwrap_or(EMPTY_METADATA_JSON).as_bytes(),
    ))
}

/// The exact bytes [`event_hash_v3`] hashes, as a string. Exposed for vector tests and diagnostics.
pub fn event_payload_v3(f: &EventFields<'_>) -> String {
    let mut out = String::with_capacity(320);
    out.push('[');
    out.push_str(&f.sequence.to_string());
    for field in [
        format!("{:.6}", f.timestamp),
        f.action.to_string(),
        f.category.to_string(),
        f.key.to_string(),
        f.scope.to_string(),
        f.value_sha256.to_string(),
        f.prev_hash.to_string(),
        f.author_id.unwrap_or("").to_string(),
        metadata_digest(f.metadata_json),
    ] {
        out.push(',');
        out.push_str(&json_quote(&field));
    }
    out.push(']');
    out
}

/// Format 3 event hash: SHA-256 hex of [`event_payload_v3`].
pub fn event_hash_v3(f: &EventFields<'_>) -> String {
    hex(&sha256(event_payload_v3(f).as_bytes()))
}

/// Decode a 32-byte lowercase hex commitment salt.
pub fn decode_salt_hex(salt_hex: &str) -> Result<[u8; 32], &'static str> {
    if salt_hex.len() != 64 {
        return Err("commitment_salt must be 64 lowercase hex characters (32 bytes)");
    }
    let bytes = salt_hex.as_bytes();
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = match bytes[i * 2] {
            b'0'..=b'9' => bytes[i * 2] - b'0',
            b'a'..=b'f' => bytes[i * 2] - b'a' + 10,
            _ => return Err("commitment_salt must be lowercase hex"),
        };
        let lo = match bytes[i * 2 + 1] {
            b'0'..=b'9' => bytes[i * 2 + 1] - b'0',
            b'a'..=b'f' => bytes[i * 2 + 1] - b'a' + 10,
            _ => return Err("commitment_salt must be lowercase hex"),
        };
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn salted_commitment(
    domain: &[u8],
    salt_hex: &str,
    payload: &[u8],
) -> Result<String, &'static str> {
    let salt = decode_salt_hex(salt_hex)?;
    let mut buf = Vec::with_capacity(domain.len() + 33 + payload.len());
    buf.extend_from_slice(domain);
    buf.extend_from_slice(&salt);
    buf.push(0u8);
    buf.extend_from_slice(payload);
    Ok(hex(&sha256(&buf)))
}

/// Format 4 salted commitment to `(scope, category, key)`.
pub fn locator_commitment_v4(
    salt_hex: &str,
    scope: &str,
    category: &str,
    key: &str,
) -> Result<String, &'static str> {
    let mut loc = String::with_capacity(scope.len() + category.len() + key.len() + 12);
    loc.push('[');
    loc.push_str(&json_quote(scope));
    loc.push(',');
    loc.push_str(&json_quote(category));
    loc.push(',');
    loc.push_str(&json_quote(key));
    loc.push(']');
    salted_commitment(LOCATOR_COMMIT_DOMAIN, salt_hex, loc.as_bytes())
}

/// Format 4 salted commitment to `value_sha256`.
pub fn value_commitment_v4(salt_hex: &str, value_sha256: &str) -> Result<String, &'static str> {
    salted_commitment(VALUE_COMMIT_DOMAIN, salt_hex, value_sha256.as_bytes())
}

/// Format 4 salted commitment to canonical `metadata_json` (`{}` when `None`).
pub fn meta_commitment_v4(
    salt_hex: &str,
    metadata_json: Option<&str>,
) -> Result<String, &'static str> {
    salted_commitment(
        META_COMMIT_DOMAIN,
        salt_hex,
        metadata_json.unwrap_or(EMPTY_METADATA_JSON).as_bytes(),
    )
}

/// The committed fields one format 4 event's hash covers.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct EventFieldsV4<'a> {
    pub sequence: u64,
    /// Seconds since the UNIX epoch; hashed as its `.6f` rendering.
    pub timestamp: f64,
    pub action: &'a str,
    pub scope: &'a str,
    pub locator_commitment: &'a str,
    pub value_commitment: &'a str,
    pub prev_hash: &'a str,
    pub author_id: Option<&'a str>,
    pub meta_commitment: &'a str,
}

/// The exact bytes [`event_hash_v4`] hashes, as a string.
pub fn event_payload_v4(f: &EventFieldsV4<'_>) -> String {
    let mut out = String::with_capacity(384);
    out.push_str("[4,");
    out.push_str(&f.sequence.to_string());
    for field in [
        format!("{:.6}", f.timestamp),
        f.action.to_string(),
        f.scope.to_string(),
        f.locator_commitment.to_string(),
        f.value_commitment.to_string(),
        f.prev_hash.to_string(),
        f.author_id.unwrap_or("").to_string(),
        f.meta_commitment.to_string(),
    ] {
        out.push(',');
        out.push_str(&json_quote(&field));
    }
    out.push(']');
    out
}

/// Format 4 event hash: SHA-256 hex of [`event_payload_v4`].
pub fn event_hash_v4(f: &EventFieldsV4<'_>) -> String {
    hex(&sha256(event_payload_v4(f).as_bytes()))
}

/// Canonical domain-separated bytes signed for a legacy (pre-format-4) row redaction record.
pub fn redaction_payload_v1(
    sequence: u64,
    original_format: u8,
    original_event_hash: &str,
    incident_id: &str,
    author_id: Option<&str>,
) -> Vec<u8> {
    let mut message = Vec::with_capacity(REDACTION_MAC_DOMAIN.len() + 160);
    message.extend_from_slice(REDACTION_MAC_DOMAIN);
    message.push(b'[');
    message.extend_from_slice(sequence.to_string().as_bytes());
    message.push(b',');
    message.extend_from_slice(original_format.to_string().as_bytes());
    message.push(b',');
    message.extend_from_slice(json_quote(original_event_hash).as_bytes());
    message.push(b',');
    message.extend_from_slice(json_quote(incident_id).as_bytes());
    message.push(b',');
    message.extend_from_slice(json_quote(author_id.unwrap_or("")).as_bytes());
    message.push(b']');
    message
}

/// HMAC-SHA256 hex authenticating a legacy-row redaction record under `signing_key`.
pub fn try_redaction_mac_v1(
    signing_key: &[u8],
    sequence: u64,
    original_format: u8,
    original_event_hash: &str,
    incident_id: &str,
    author_id: Option<&str>,
) -> Result<String, BackendError> {
    let msg = redaction_payload_v1(
        sequence,
        original_format,
        original_event_hash,
        incident_id,
        author_id,
    );
    try_hmac_sha256_hex(signing_key, &msg)
}

/// [`try_redaction_mac_v1`], panicking only where [`hmac_sha256_hex`] does.
pub fn redaction_mac_v1(
    signing_key: &[u8],
    sequence: u64,
    original_format: u8,
    original_event_hash: &str,
    incident_id: &str,
    author_id: Option<&str>,
) -> String {
    try_redaction_mac_v1(
        signing_key,
        sequence,
        original_format,
        original_event_hash,
        incident_id,
        author_id,
    )
    .unwrap_or_else(|e| panic!("{e}"))
}

/// Version 1 head MAC: HMAC-SHA256 hex over `"kibisis audit head v1:[sequence,"event_hash"]"`.
///
/// Panics only where [`hmac_sha256_hex`] does (a `fips` build whose provider refuses the key);
/// [`try_head_mac_v1`] reports that as an error.
pub fn head_mac_v1(signing_key: &[u8], sequence: u64, event_hash: &str) -> String {
    try_head_mac_v1(signing_key, sequence, event_hash).unwrap_or_else(|e| panic!("{e}"))
}

/// [`head_mac_v1`], reporting a backend that refuses instead of panicking. Always `Ok` in the
/// default build.
pub fn try_head_mac_v1(
    signing_key: &[u8],
    sequence: u64,
    event_hash: &str,
) -> Result<String, BackendError> {
    let mut message = Vec::with_capacity(HEAD_MAC_DOMAIN.len() + 90);
    message.extend_from_slice(HEAD_MAC_DOMAIN);
    message.push(b'[');
    message.extend_from_slice(sequence.to_string().as_bytes());
    message.push(b',');
    message.extend_from_slice(json_quote(event_hash).as_bytes());
    message.push(b']');
    try_hmac_sha256_hex(signing_key, &message)
}

/// The signed chain head: which row is last, under which hash, and the MAC binding the two.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournalHead {
    pub sequence: u64,
    pub event_hash: String,
    pub mac: String,
}

impl JournalHead {
    /// Sign `(sequence, event_hash)` as the current head. Panics only where [`head_mac_v1`]
    /// does; [`JournalHead::try_sign`] reports that as an error.
    pub fn sign(signing_key: &[u8], sequence: u64, event_hash: &str) -> Self {
        Self::try_sign(signing_key, sequence, event_hash).unwrap_or_else(|e| panic!("{e}"))
    }

    /// [`JournalHead::sign`], reporting a backend that refuses instead of panicking. Always
    /// `Ok` in the default build.
    pub fn try_sign(
        signing_key: &[u8],
        sequence: u64,
        event_hash: &str,
    ) -> Result<Self, BackendError> {
        Ok(JournalHead {
            sequence,
            event_hash: event_hash.to_string(),
            mac: try_head_mac_v1(signing_key, sequence, event_hash)?,
        })
    }
}

/// Why a journal failed [`verify_chain`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChainError {
    /// Row `index` (0-based) carries `sequence` instead of `index + 1`: a gap, duplicate or reorder.
    Sequence { index: usize, sequence: u64 },
    /// A row this crate cannot recompute (only formats 3 and 4 are supported).
    UnsupportedFormat { sequence: u64, format: u8 },
    /// A row's `prev_hash` is not the previous row's `event_hash`.
    BrokenLink { sequence: u64 },
    /// A row's recorded `event_hash` is not the hash of its fields: the row was edited.
    HashMismatch { sequence: u64 },
    /// A format 4 row is missing a required commitment or carries an invalid salt.
    InvalidCommitment { sequence: u64 },
    /// An unredacted format 4 row's cleartext does not match its stored salted commitment.
    CommitmentMismatch { sequence: u64 },
    /// A redacted row still retains cleartext fields or salt.
    IncompleteRedaction { sequence: u64 },
    /// A row is marked redacted with no later `journal_redaction` event naming its sequence.
    UnrecordedRedaction { sequence: u64 },
    /// Format 3+ rows exist but no signed head does.
    MissingHead,
    /// The head's MAC does not verify under the signing key.
    HeadMac,
    /// The head's MAC could not be computed, so the head is unchecked. Only a build with the
    /// `fips` feature returns this, when the active OpenSSL provider refuses the signing key.
    HeadMacUnavailable(String),
    /// The head is signed for a row past the end of the journal: rows were removed from the tail.
    TailCut {
        head_sequence: u64,
        last_sequence: Option<u64>,
    },
    /// The head is signed for a row that is not the last one (or for a different hash at that sequence).
    HeadMismatch {
        head_sequence: u64,
        last_sequence: u64,
    },
}

impl fmt::Display for ChainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ChainError::Sequence { index, sequence } => {
                write!(f, "row {index} has sequence {sequence}, expected {}", index + 1)
            }
            ChainError::UnsupportedFormat { sequence, format } => {
                write!(f, "row {sequence} has journal format {format}; this crate verifies formats 3 and 4")
            }
            ChainError::BrokenLink { sequence } => write!(f, "row {sequence} does not link to the row before it"),
            ChainError::HashMismatch { sequence } => write!(f, "row {sequence} was edited: hash mismatch"),
            ChainError::InvalidCommitment { sequence } => {
                write!(f, "row {sequence} has missing or invalid format 4 commitment fields")
            }
            ChainError::CommitmentMismatch { sequence } => {
                write!(f, "row {sequence} cleartext does not match its salted commitment")
            }
            ChainError::IncompleteRedaction { sequence } => {
                write!(f, "redacted row {sequence} still contains cleartext or commitment salt")
            }
            ChainError::UnrecordedRedaction { sequence } => {
                write!(f, "redacted row {sequence} is not covered by a later journal_redaction event")
            }
            ChainError::MissingHead => write!(f, "journal has no signed head"),
            ChainError::HeadMac => write!(f, "signed head does not verify under the signing key"),
            ChainError::HeadMacUnavailable(why) => {
                write!(f, "signed head was not checked: {why}")
            }
            ChainError::TailCut {
                head_sequence,
                last_sequence,
            } => write!(
                f,
                "journal truncated: head signed at sequence {head_sequence}, last row is {}",
                last_sequence.map_or("none".to_string(), |s| s.to_string())
            ),
            ChainError::HeadMismatch {
                head_sequence,
                last_sequence,
            } => write!(
                f,
                "head signed at sequence {head_sequence} does not name the last row ({last_sequence})"
            ),
        }
    }
}

impl std::error::Error for ChainError {}

fn constant_time_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Extract non-negative integer sequences from a JSON array field named `field_name` in canonical
/// `metadata_json`, without pulling in a JSON parser dependency.
fn extract_u64_array(metadata_json: &str, field_name: &str) -> Vec<u64> {
    let needle = format!("\"{field_name}\":");
    let Some(pos) = metadata_json.find(&needle) else {
        return Vec::new();
    };
    let rest = metadata_json[pos + needle.len()..].trim_start();
    if !rest.starts_with('[') {
        return Vec::new();
    }
    let Some(end) = rest.find(']') else {
        return Vec::new();
    };
    let inner = &rest[1..end];
    let mut out = Vec::new();
    for part in inner.split(',') {
        let t = part.trim();
        if let Ok(v) = t.parse::<u64>() {
            out.push(v);
        }
    }
    out
}

/// Verify every link and hash in `events`, then the signed head.
///
/// Rows must be in order with sequences `1..=n`. Supports format 3 and format 4 rows (including
/// redacted format 4 rows covered by a later `journal_redaction` event). With a head, its MAC must
/// verify under `signing_key` and it must name the last row.
pub fn verify_chain(
    events: &[AuditEvent],
    head: Option<&JournalHead>,
    signing_key: &[u8],
) -> Result<(), ChainError> {
    verify_chain_with(events, head, signing_key, false)
}

/// [`verify_chain`] with the head demanded (`head_required`) even when `events` is empty or holds no
/// format 3+ row.
pub fn verify_chain_with(
    events: &[AuditEvent],
    head: Option<&JournalHead>,
    signing_key: &[u8],
    head_required: bool,
) -> Result<(), ChainError> {
    let mut expected_prev = GENESIS_HASH;
    let mut redacted_v4_pending: BTreeSet<u64> = BTreeSet::new();

    for (index, ev) in events.iter().enumerate() {
        if ev.sequence != (index as u64) + 1 {
            return Err(ChainError::Sequence {
                index,
                sequence: ev.sequence,
            });
        }
        if ev.prev_hash != expected_prev {
            return Err(ChainError::BrokenLink {
                sequence: ev.sequence,
            });
        }
        match ev.format {
            3 => {
                if ev.redacted {
                    return Err(ChainError::UnsupportedFormat {
                        sequence: ev.sequence,
                        format: ev.format,
                    });
                }
                if !constant_time_eq(&event_hash_v3(&ev.fields()), &ev.event_hash) {
                    return Err(ChainError::HashMismatch {
                        sequence: ev.sequence,
                    });
                }
            }
            4 => {
                let (Some(loc), Some(val), Some(meta)) = (
                    ev.locator_commitment.as_deref(),
                    ev.value_commitment.as_deref(),
                    ev.meta_commitment.as_deref(),
                ) else {
                    return Err(ChainError::InvalidCommitment {
                        sequence: ev.sequence,
                    });
                };
                if ev.redacted {
                    let meta_empty = matches!(ev.metadata_json.as_deref(), None | Some("{}"));
                    if !ev.category.is_empty()
                        || !ev.key.is_empty()
                        || !ev.value_sha256.is_empty()
                        || !meta_empty
                        || ev.commitment_salt.is_some()
                    {
                        return Err(ChainError::IncompleteRedaction {
                            sequence: ev.sequence,
                        });
                    }
                    redacted_v4_pending.insert(ev.sequence);
                } else {
                    let Some(salt) = ev.commitment_salt.as_deref() else {
                        return Err(ChainError::InvalidCommitment {
                            sequence: ev.sequence,
                        });
                    };
                    let exp_loc = locator_commitment_v4(salt, &ev.scope, &ev.category, &ev.key)
                        .map_err(|_| ChainError::InvalidCommitment {
                            sequence: ev.sequence,
                        })?;
                    let exp_val = value_commitment_v4(salt, &ev.value_sha256).map_err(|_| {
                        ChainError::InvalidCommitment {
                            sequence: ev.sequence,
                        }
                    })?;
                    let exp_meta =
                        meta_commitment_v4(salt, ev.metadata_json.as_deref()).map_err(|_| {
                            ChainError::InvalidCommitment {
                                sequence: ev.sequence,
                            }
                        })?;
                    if !constant_time_eq(&exp_loc, loc)
                        || !constant_time_eq(&exp_val, val)
                        || !constant_time_eq(&exp_meta, meta)
                    {
                        return Err(ChainError::CommitmentMismatch {
                            sequence: ev.sequence,
                        });
                    }
                }
                let expected = event_hash_v4(&EventFieldsV4 {
                    sequence: ev.sequence,
                    timestamp: ev.timestamp as f64,
                    action: &ev.action,
                    scope: &ev.scope,
                    locator_commitment: loc,
                    value_commitment: val,
                    prev_hash: &ev.prev_hash,
                    author_id: ev.author_id.as_deref(),
                    meta_commitment: meta,
                });
                if !constant_time_eq(&expected, &ev.event_hash) {
                    return Err(ChainError::HashMismatch {
                        sequence: ev.sequence,
                    });
                }
                if ev.action == "journal_redaction" {
                    if let Some(mj) = ev.metadata_json.as_deref() {
                        for seq in extract_u64_array(mj, "redacted_sequences") {
                            if seq < ev.sequence {
                                redacted_v4_pending.remove(&seq);
                            }
                        }
                    }
                }
            }
            other => {
                return Err(ChainError::UnsupportedFormat {
                    sequence: ev.sequence,
                    format: other,
                });
            }
        }
        expected_prev = &ev.event_hash;
    }

    if let Some(&seq) = redacted_v4_pending.iter().next() {
        return Err(ChainError::UnrecordedRedaction { sequence: seq });
    }

    let anchored = head_required || events.iter().any(|ev| ev.format >= 3);
    let head = match head {
        None if anchored => return Err(ChainError::MissingHead),
        None => return Ok(()),
        Some(h) => h,
    };
    let expected_mac = try_head_mac_v1(signing_key, head.sequence, &head.event_hash)
        .map_err(|e| ChainError::HeadMacUnavailable(e.to_string()))?;
    if !constant_time_eq(&expected_mac, &head.mac) {
        return Err(ChainError::HeadMac);
    }
    match events.last() {
        None => Err(ChainError::TailCut {
            head_sequence: head.sequence,
            last_sequence: None,
        }),
        Some(last) if head.sequence > last.sequence => Err(ChainError::TailCut {
            head_sequence: head.sequence,
            last_sequence: Some(last.sequence),
        }),
        Some(last) if head.sequence != last.sequence || head.event_hash != last.event_hash => {
            Err(ChainError::HeadMismatch {
                head_sequence: head.sequence,
                last_sequence: last.sequence,
            })
        }
        Some(_) => Ok(()),
    }
}
