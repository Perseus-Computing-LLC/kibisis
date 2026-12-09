//! # kibisis
//!
//! Local memory for AI agents, with leases so one writer works on shared state at a time.
//!
//! Agents that run in parallel can overwrite each other's changes when they read, modify and
//! write the same state. This crate provides:
//!
//! 1. **Memory entries**: values stored by category and key, with a version number that only
//!    goes up, and soft archiving.
//! 2. **Leases**: time-limited and held by one worker at a time. Each lease carries a fencing
//!    token that only goes up, so storage that compares tokens can reject a worker whose lease
//!    expired. The vault does not compare them for you. [`InMemoryLeaseCoordinator`] works
//!    across threads in one process; [`FileLeaseCoordinator`] works across processes that
//!    share one local filesystem (one machine) through per-resource file locks, and keeps each
//!    resource's highest token in its own file so a removed or rolled-back state file cannot
//!    bring tokens back down (removing that file too is outside what it guards against).
//! 3. **No encryption here**: this crate keeps memory in RAM and does not encrypt it. The
//!    Python package is the encrypted, on-disk vault (AES-256-GCM entries, optional SQLCipher
//!    whole-file encryption).
//!
//! ## Architecture Overview
//!
//! - [`MemoryVault`]: Trait defining storage operations ([`MemoryVault::put`],
//!   [`MemoryVault::get`], [`MemoryVault::search`], [`MemoryVault::archive`]).
//! - [`InMemoryMemoryVault`]: Thread-safe reference implementation protected by mutex locks.
//! - [`LeaseCoordinator`]: Trait defining atomic lease acquisition, renewal, and release.
//! - [`InMemoryLeaseCoordinator`]: Reference lease coordinator using monotonic fencing tokens.
//! - [`FileLeaseCoordinator`]: Lease coordinator for processes on one machine, kept in files
//!   in one directory on a local filesystem (network filesystems are not supported).
//!
//! ## Quick Start
//!
//! ```rust
//! use std::time::Duration;
//! use kibisis::{InMemoryLeaseCoordinator, InMemoryMemoryVault, LeaseCoordinator, MemoryEntity, MemoryVault};
//!
//! // 1. Store and retrieve memory records
//! let mut vault = InMemoryMemoryVault::new();
//! let note = MemoryEntity::new("agent_state", "step_4", "Compiled unit test binary");
//! let saved = vault.put(&note).expect("Put must succeed");
//! assert_eq!(saved.version, 1);
//!
//! let retrieved = vault.get("agent_state", "step_4").expect("Get must succeed").unwrap();
//! assert_eq!(retrieved.content, "Compiled unit test binary");
//!
//! // 2. Coordinate concurrent access with fencing tokens
//! let mut coordinator = InMemoryLeaseCoordinator::new();
//! let ttl = Duration::from_secs(30);
//!
//! let lease = coordinator.acquire("shared_database", "worker_alpha", ttl)
//!     .expect("Worker alpha acquires lease");
//! assert_eq!(lease.fencing_token, 1);
//!
//! // Competing worker is rejected while lease is held
//! assert!(coordinator.acquire("shared_database", "worker_beta", ttl).is_err());
//!
//! // Worker alpha releases lease
//! assert!(coordinator.release(&lease).expect("Release must succeed"));
//! ```

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub mod backend;
mod file_lease;
pub mod journal;

pub use file_lease::FileLeaseCoordinator;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// SHA-256 (FIPS 180-4) as lowercase hex; see [`sha256`].
pub fn sha256_hex(input: &[u8]) -> String {
    let mut result = String::with_capacity(64);
    for b in sha256(input) {
        result.push_str(&format!("{b:02x}"));
    }
    result
}

/// SHA-256 (FIPS 180-4) digest bytes. The default build computes it in this crate with no
/// dependencies; a build with the `fips` feature asks the system OpenSSL for it (see
/// [`backend`]). Both return the same bytes.
pub fn sha256(input: &[u8]) -> [u8; 32] {
    backend::sha256(input)
}

/// Which cryptographic implementation this build calls: `"rust"` or, with the `fips` feature,
/// `"openssl"`. [`backend::info`] has the detail.
pub fn crypto_backend() -> &'static str {
    if cfg!(feature = "fips") {
        "openssl"
    } else {
        "rust"
    }
}

/// Exact and canonical SHA-256 digests a tombstone records for a value.
///
/// The canonical digest is empty when the value canonicalizes to nothing (for example
/// punctuation only); such values are matched by their exact digest alone.
fn value_digests(content: &str) -> (String, String) {
    let exact = sha256_hex(content.as_bytes());
    let can_text = canonicalize_text(content);
    let canonical = if can_text.is_empty() {
        String::new()
    } else {
        sha256_hex(can_text.as_bytes())
    };
    (exact, canonical)
}

/// Canonicalize text for evasion-resistant comparison and hashing.
///
/// Performs compatibility normalization (fullwidth ASCII folding), strips invisible
/// zero-width/format and control characters, replaces punctuation and symbols with
/// spaces, folds case to lowercase, and collapses whitespace runs to single spaces.
pub fn canonicalize_text(input: &str) -> String {
    if input.is_empty() {
        return String::new();
    }
    let mut normalized = String::with_capacity(input.len());
    for raw_ch in input.chars() {
        // Normalize fullwidth ASCII compatibility characters (U+FF01..=U+FF5E) and ideographic space (U+3000)
        let ch = match raw_ch as u32 {
            0xFF01..=0xFF5E => char::from_u32((raw_ch as u32) - 0xFEE0).unwrap_or(raw_ch),
            0x3000 => ' ',
            _ => raw_ch,
        };
        if ch.is_whitespace() {
            normalized.push(' ');
            continue;
        }
        // Strip invisible Unicode format/control characters (Cf/Cc: zero-width spaces/joiners, soft hyphen, BOM)
        let cp = ch as u32;
        if ch.is_control()
            || cp == 0x00AD
            || (0x200B..=0x200F).contains(&cp)
            || (0x202A..=0x202E).contains(&cp)
            || (0x2060..=0x206F).contains(&cp)
            || cp == 0xFEFF
        {
            continue;
        }
        if ch.is_alphanumeric() {
            for lc in ch.to_lowercase() {
                normalized.push(lc);
            }
        } else {
            // Treat punctuation and symbols as word separators
            normalized.push(' ');
        }
    }
    normalized.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Discrete epistemic status for cognitive assertions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EpistemicState {
    Candidate,
    Verified,
    Disputed,
    Revoked,
}

impl EpistemicState {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Candidate => "candidate",
            Self::Verified => "verified",
            Self::Disputed => "disputed",
            Self::Revoked => "revoked",
        }
    }

    pub fn from_str_opt(s: &str) -> Option<Self> {
        match s.to_lowercase().as_str() {
            "candidate" => Some(Self::Candidate),
            "verified" => Some(Self::Verified),
            "disputed" => Some(Self::Disputed),
            "revoked" => Some(Self::Revoked),
            _ => None,
        }
    }
}

/// Structured cognitive memory record stored in the vault.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryEntity {
    /// Optional auto-incrementing database identifier.
    pub id: Option<u64>,
    /// Logical partition or namespace (for example: conventions, user_prefs, agent_state).
    pub category: String,
    /// Unique identifier within the category namespace and scope.
    pub key: String,
    /// Raw payload content of the memory entry.
    pub content: String,
    /// Monotonically increasing revision number, incremented on each update.
    pub version: u64,
    /// Soft deletion marker. Archived entities are excluded from normal search queries.
    pub archived: bool,
    /// Creation timestamp in seconds since the UNIX epoch.
    pub created_at: u64,
    /// Last update timestamp in seconds since the UNIX epoch.
    pub updated_at: u64,
    /// Epistemic status (Candidate, Verified, Disputed, Revoked).
    pub epistemic_state: EpistemicState,
    /// Real-world valid time start in seconds since UNIX epoch.
    pub valid_from: Option<u64>,
    /// Real-world valid time end/expiration in seconds since UNIX epoch.
    pub valid_until: Option<u64>,
    /// Scope partition for workspace or multi-tenant boundary isolation.
    pub scope: String,
}

impl MemoryEntity {
    /// Construct a new unarchived memory entity at version 1 with current timestamp.
    pub fn new(
        category: impl Into<String>,
        key: impl Into<String>,
        content: impl Into<String>,
    ) -> Self {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        Self {
            id: None,
            category: category.into(),
            key: key.into(),
            content: content.into(),
            version: 1,
            archived: false,
            created_at: now,
            updated_at: now,
            epistemic_state: EpistemicState::Verified,
            valid_from: None,
            valid_until: None,
            scope: "default".to_string(),
        }
    }

    /// Construct a scoped memory entity with epistemic state and bi-temporal bounds.
    pub fn new_scoped(
        category: impl Into<String>,
        key: impl Into<String>,
        content: impl Into<String>,
        scope: impl Into<String>,
        epistemic_state: EpistemicState,
        valid_from: Option<u64>,
        valid_until: Option<u64>,
    ) -> Self {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        Self {
            id: None,
            category: category.into(),
            key: key.into(),
            content: content.into(),
            version: 1,
            archived: false,
            created_at: now,
            updated_at: now,
            epistemic_state,
            valid_from,
            valid_until,
            scope: scope.into(),
        }
    }
}

/// Tamper-evident mutation audit event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEvent {
    pub sequence: u64,
    /// Whole seconds since the UNIX epoch.
    pub timestamp: u64,
    pub action: String,
    pub category: String,
    pub key: String,
    pub scope: String,
    pub value_sha256: String,
    pub prev_hash: String,
    pub event_hash: String,
    pub author_id: Option<String>,
    /// Canonical metadata JSON (sorted keys, compact), or `None` for no metadata. See
    /// [`journal::EventFields::metadata_json`].
    pub metadata_json: Option<String>,
    /// Journal layout the row was hashed under; see [`journal::JOURNAL_FORMAT`].
    pub format: u8,
    /// Per-row 32-byte lowercase hex salt used for format 4 commitments (`None` when redacted or format < 4).
    pub commitment_salt: Option<String>,
    /// Format 4 salted commitment to `(scope, category, key)`.
    pub locator_commitment: Option<String>,
    /// Format 4 salted commitment to `value_sha256`.
    pub value_commitment: Option<String>,
    /// Format 4 salted commitment to canonical `metadata_json`.
    pub meta_commitment: Option<String>,
    /// True once a principal redaction cleared this row's cleartext fields.
    pub redacted: bool,
}

impl AuditEvent {
    /// The fields this event's hash covers, as [`journal::event_hash_v3`] takes them.
    pub fn fields(&self) -> journal::EventFields<'_> {
        journal::EventFields {
            sequence: self.sequence,
            timestamp: self.timestamp as f64,
            action: &self.action,
            category: &self.category,
            key: &self.key,
            scope: &self.scope,
            value_sha256: &self.value_sha256,
            prev_hash: &self.prev_hash,
            author_id: self.author_id.as_deref(),
            metadata_json: self.metadata_json.as_deref(),
        }
    }
}

/// Distributed concurrency lease granting single-writer privileges.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lease {
    /// Name of the protected resource or table.
    pub resource: String,
    /// Unique identifier of the agent process holding the lease.
    pub holder_id: String,
    /// Monotonically increasing integer token to prevent stale writes.
    pub fencing_token: u64,
    /// Timestamp when the lease was granted in seconds since UNIX epoch.
    pub acquired_at: u64,
    /// Expiration deadline in seconds since UNIX epoch.
    pub expires_at: u64,
}

impl Lease {
    /// Check whether the current system time has passed the expiration deadline.
    pub fn is_expired(&self) -> bool {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        now >= self.expires_at
    }
}

/// Search match returned from memory queries.
#[derive(Debug, Clone, PartialEq)]
pub struct SearchResult {
    /// The matching memory entity.
    pub entity: MemoryEntity,
    /// Relevance score between 0.0 and 1.0.
    pub score: f64,
}

/// Errors returned by memory vault storage operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VaultError {
    /// Requested entity does not exist.
    NotFound(String),
    /// Underlying storage or locking failure.
    StorageError(String),
}

impl std::fmt::Display for VaultError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound(msg) => write!(f, "Entity not found: {}", msg),
            Self::StorageError(msg) => write!(f, "Storage error: {}", msg),
        }
    }
}

impl std::error::Error for VaultError {}

/// Errors returned during lease acquisition, renewal, or release.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LeaseError {
    /// Resource is already held by another active worker.
    Conflict(String),
    /// Attempted operation on an expired lease.
    Expired(String),
    /// Fencing token mismatch indicating a superseded lease.
    InvalidToken(String),
}

impl std::fmt::Display for LeaseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Conflict(msg) => write!(f, "Lease conflict: {}", msg),
            Self::Expired(msg) => write!(f, "Lease expired: {}", msg),
            Self::InvalidToken(msg) => write!(f, "Invalid fencing token: {}", msg),
        }
    }
}

impl std::error::Error for LeaseError {}

/// Core trait defining persistent cognitive memory storage.
pub trait MemoryVault: Send + Sync {
    /// Insert or update a memory entity, automatically advancing version numbers.
    fn put(&mut self, entity: &MemoryEntity) -> Result<MemoryEntity, VaultError>;

    /// Fetch a memory entity by category, key, and scope. Returns Ok(None) if not found.
    fn get(&self, category: &str, key: &str) -> Result<Option<MemoryEntity>, VaultError>;

    /// Fetch a memory entity with explicit scope.
    fn get_scoped(
        &self,
        category: &str,
        key: &str,
        scope: &str,
    ) -> Result<Option<MemoryEntity>, VaultError>;

    /// Search unarchived memory entries matching query substring with default filters.
    fn search(
        &self,
        query: &str,
        category: Option<&str>,
        limit: usize,
    ) -> Result<Vec<SearchResult>, VaultError>;

    /// Search memory entries with strict scope, epistemic status, and bi-temporal validity filtering.
    #[allow(clippy::too_many_arguments)]
    fn search_scoped(
        &self,
        query: &str,
        category: Option<&str>,
        limit: usize,
        scope: &str,
        epistemic_state: Option<EpistemicState>,
        as_of_valid_time: Option<u64>,
        include_unverified: bool,
    ) -> Result<Vec<SearchResult>, VaultError>;

    /// Mark an entity as archived without deleting its record.
    fn archive(&mut self, category: &str, key: &str) -> Result<bool, VaultError>;

    /// Mark an entity as archived within a specific scope.
    fn archive_scoped(
        &mut self,
        category: &str,
        key: &str,
        scope: &str,
    ) -> Result<bool, VaultError>;

    /// Tombstone an entity by digest and purge plaintext content.
    fn tombstone(
        &mut self,
        category: &str,
        key: &str,
        reason: &str,
        author_id: Option<&str>,
        scope: &str,
    ) -> Result<String, VaultError>;

    /// Check if a content string is tombstoned under category, key, and scope.
    fn is_tombstoned(&self, category: &str, key: &str, content: &str, scope: &str) -> bool;

    /// Stage a candidate assertion awaiting human review / empirical verification.
    fn admit_candidate(
        &mut self,
        category: &str,
        key: &str,
        content: &str,
        scope: &str,
        valid_from: Option<u64>,
        valid_until: Option<u64>,
    ) -> Result<MemoryEntity, VaultError>;

    /// Review and update epistemic status of an entity (Human-in-the-loop admission gate).
    fn review_entity(
        &mut self,
        category: &str,
        key: &str,
        verdict: EpistemicState,
        scope: &str,
        reviewer_id: Option<&str>,
        notes: Option<&str>,
    ) -> Result<MemoryEntity, VaultError>;

    /// Fetch chronological audit trail.
    fn list_audit_events(&self, scope: Option<&str>, limit: usize) -> Vec<AuditEvent>;

    /// Verify cryptographic integrity of append-only audit hash chain.
    fn verify_audit_chain(&self, scope: Option<&str>) -> bool;
}

/// Trait defining atomic single-writer lease coordination.
pub trait LeaseCoordinator: Send + Sync {
    /// Attempt to acquire an exclusive lease for the named resource.
    fn acquire(
        &mut self,
        resource: &str,
        holder_id: &str,
        ttl: Duration,
    ) -> Result<Lease, LeaseError>;

    /// Extend the expiration deadline of an actively held lease.
    fn renew(&mut self, lease: &Lease, ttl: Duration) -> Result<bool, LeaseError>;

    /// Voluntarily relinquish an actively held lease before expiration.
    fn release(&mut self, lease: &Lease) -> Result<bool, LeaseError>;
}

/// In-memory reference implementation of [`MemoryVault`].
///
/// The audit journal is written in [`journal::JOURNAL_FORMAT`] (format 3): each row's hash is
/// [`journal::event_hash_v3`] over its fields, and every append re-signs the chain head with
/// [`journal::head_mac_v1`] under the vault's signing key, so [`InMemoryMemoryVault::verify_audit_journal`]
/// detects rows cut from the tail as well as edits in the middle.
#[derive(Clone)]
#[allow(clippy::type_complexity)]
pub struct InMemoryMemoryVault {
    // Key: (category, key, scope)
    entities: Arc<Mutex<HashMap<(String, String, String), MemoryEntity>>>,
    // Key: (category, key, scope, value_sha256) -> reason
    tombstones: Arc<Mutex<HashMap<(String, String, String, String), String>>>,
    // Audit log
    audit_journal: Arc<Mutex<Vec<AuditEvent>>>,
    // Signed head: the last row's sequence and hash under an HMAC with `signing_key`.
    audit_head: Arc<Mutex<Option<journal::JournalHead>>>,
    signing_key: Arc<Vec<u8>>,
}

impl Default for InMemoryMemoryVault {
    /// A vault with its own signing key; see [`InMemoryMemoryVault::new`].
    fn default() -> Self {
        Self::with_signing_key(&fresh_signing_key())
    }
}

/// A per-vault key for the audit head when the caller supplies none.
///
/// Not a secret: it mixes the clock, the process id and a counter through SHA-256 so that two vaults
/// in one process do not share a key. Like the Python vault opened without a passphrase, such a head
/// catches accidental truncation, not an attacker who can read the process. Pass a key derived from a
/// secret to [`InMemoryMemoryVault::with_signing_key`] for the stronger guarantee.
fn fresh_signing_key() -> [u8; 32] {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let mut seed = Vec::with_capacity(64);
    seed.extend_from_slice(b"kibisis in-memory audit head key:");
    seed.extend_from_slice(&nanos.to_le_bytes());
    seed.extend_from_slice(&std::process::id().to_le_bytes());
    seed.extend_from_slice(&COUNTER.fetch_add(1, Ordering::Relaxed).to_le_bytes());
    sha256(&seed)
}

impl InMemoryMemoryVault {
    /// Construct a new empty in-memory vault with a fresh, non-secret signing key for its audit head.
    pub fn new() -> Self {
        Self::default()
    }

    /// Construct a new empty in-memory vault whose audit head is signed under `signing_key`.
    ///
    /// Use a key derived from a secret when the head must resist deliberate truncation, not only
    /// accidental loss. The same key given to [`journal::verify_chain`] verifies the journal outside
    /// the vault.
    pub fn with_signing_key(signing_key: &[u8]) -> Self {
        Self {
            entities: Arc::default(),
            tombstones: Arc::default(),
            audit_journal: Arc::default(),
            audit_head: Arc::default(),
            signing_key: Arc::new(signing_key.to_vec()),
        }
    }

    /// The signed chain head, or `None` before the first append.
    pub fn audit_head(&self) -> Option<journal::JournalHead> {
        self.audit_head.lock().ok().and_then(|h| h.clone())
    }

    /// Verify every link, every row's hash and the signed head; see [`journal::verify_chain`].
    ///
    /// [`MemoryVault::verify_audit_chain`] is this check reduced to a boolean.
    pub fn verify_audit_journal(&self) -> Result<(), journal::ChainError> {
        let journal = self
            .audit_journal
            .lock()
            .map_err(|_| journal::ChainError::MissingHead)?;
        let head = self
            .audit_head
            .lock()
            .map_err(|_| journal::ChainError::MissingHead)?;
        journal::verify_chain(&journal, head.as_ref(), &self.signing_key)
    }

    /// Append one format 3 row to a locked journal and re-sign the head.
    ///
    /// The caller holds the journal lock so that sequence, link and head move together.
    #[allow(clippy::too_many_arguments)]
    fn append_audit(
        &self,
        journal: &mut Vec<AuditEvent>,
        timestamp: u64,
        action: &str,
        category: &str,
        key: &str,
        scope: &str,
        value_sha256: String,
        author_id: Option<&str>,
    ) -> Result<(), VaultError> {
        let sequence = (journal.len() as u64) + 1;
        let prev_hash = match journal.last() {
            Some(last) => last.event_hash.clone(),
            None => journal::GENESIS_HASH.to_string(),
        };
        let salt_hex = random_commitment_salt_hex()?;
        let locator_commitment = journal::locator_commitment_v4(&salt_hex, scope, category, key)
            .map_err(|e| VaultError::StorageError(e.to_string()))?;
        let value_commitment = journal::value_commitment_v4(&salt_hex, &value_sha256)
            .map_err(|e| VaultError::StorageError(e.to_string()))?;
        let meta_commitment = journal::meta_commitment_v4(&salt_hex, None)
            .map_err(|e| VaultError::StorageError(e.to_string()))?;
        let event_hash = journal::event_hash_v4(&journal::EventFieldsV4 {
            sequence,
            timestamp: timestamp as f64,
            action,
            scope,
            locator_commitment: &locator_commitment,
            value_commitment: &value_commitment,
            prev_hash: &prev_hash,
            author_id,
            meta_commitment: &meta_commitment,
        });
        let head = journal::JournalHead::try_sign(&self.signing_key, sequence, &event_hash)
            .map_err(|e| VaultError::StorageError(format!("cannot sign the audit head: {e}")))?;
        journal.push(AuditEvent {
            sequence,
            timestamp,
            action: action.to_string(),
            category: category.to_string(),
            key: key.to_string(),
            scope: scope.to_string(),
            value_sha256,
            prev_hash,
            event_hash,
            author_id: author_id.map(str::to_string),
            metadata_json: None,
            format: journal::JOURNAL_FORMAT,
            commitment_salt: Some(salt_hex),
            locator_commitment: Some(locator_commitment),
            value_commitment: Some(value_commitment),
            meta_commitment: Some(meta_commitment),
            redacted: false,
        });
        *self
            .audit_head
            .lock()
            .map_err(|e| VaultError::StorageError(e.to_string()))? = Some(head);
        Ok(())
    }
}

/// Generate a fresh, unpredictable 32-byte lowercase hex salt for format 4 commitments.
fn random_commitment_salt_hex() -> Result<String, VaultError> {
    let mut buf = [0u8; 32];
    #[cfg(feature = "fips")]
    {
        openssl::rand::rand_bytes(&mut buf)
            .map_err(|e| VaultError::StorageError(format!("OpenSSL CSPRNG failed: {e}")))?;
    }
    #[cfg(all(not(feature = "fips"), unix))]
    {
        use std::io::Read;
        let mut f = std::fs::File::open("/dev/urandom")
            .map_err(|e| VaultError::StorageError(format!("cannot open /dev/urandom: {e}")))?;
        f.read_exact(&mut buf)
            .map_err(|e| VaultError::StorageError(format!("cannot read /dev/urandom: {e}")))?;
    }
    #[cfg(all(not(feature = "fips"), not(unix)))]
    {
        use std::collections::hash_map::RandomState;
        use std::hash::{BuildHasher, Hasher};
        let mut seed = Vec::with_capacity(64);
        for i in 0u64..8 {
            let mut h = RandomState::new().build_hasher();
            h.write_u64(i);
            seed.extend_from_slice(&h.finish().to_le_bytes());
        }
        return Ok(sha256_hex(&seed));
    }
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for b in buf {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    Ok(out)
}

impl MemoryVault for InMemoryMemoryVault {
    fn put(&mut self, entity: &MemoryEntity) -> Result<MemoryEntity, VaultError> {
        let val_hash = sha256_hex(entity.content.as_bytes());

        // Check tombstones only if any tombstones exist
        {
            let tombstones = self
                .tombstones
                .lock()
                .map_err(|e| VaultError::StorageError(e.to_string()))?;
            if !tombstones.is_empty() {
                // A tombstone stops a value, not a key: match digests under any category or key
                // in the entity's scope (or a "*" tombstone).
                let (_, can_val_hash) = value_digests(&entity.content);
                for ((_, _, sc, h), reason) in tombstones.iter() {
                    if (sc == &entity.scope || sc == "*")
                        && (h == &val_hash || (!can_val_hash.is_empty() && h == &can_val_hash))
                    {
                        return Err(VaultError::StorageError(format!(
                            "Write rejected by tombstone: entity '{}:{}' [scope={}] matches tombstone reason: {}",
                            entity.category, entity.key, entity.scope, reason
                        )));
                    }
                }
            }
        }

        let mut store = self
            .entities
            .lock()
            .map_err(|e| VaultError::StorageError(e.to_string()))?;
        let key_tuple = (
            entity.category.clone(),
            entity.key.clone(),
            entity.scope.clone(),
        );
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let mut saved = entity.clone();
        let action;
        if let Some(existing) = store.get(&key_tuple) {
            saved.version = existing.version + 1;
            saved.created_at = existing.created_at;
            action = "update";
        } else {
            saved.version = 1;
            saved.created_at = now;
            action = "put";
        }
        saved.updated_at = now;
        saved.archived = false;

        store.insert(key_tuple, saved.clone());

        // Append to audit journal
        let mut journal = self
            .audit_journal
            .lock()
            .map_err(|e| VaultError::StorageError(e.to_string()))?;
        self.append_audit(
            &mut journal,
            now,
            action,
            &saved.category,
            &saved.key,
            &saved.scope,
            val_hash,
            None,
        )?;

        Ok(saved)
    }

    fn get(&self, category: &str, key: &str) -> Result<Option<MemoryEntity>, VaultError> {
        self.get_scoped(category, key, "default")
    }

    fn get_scoped(
        &self,
        category: &str,
        key: &str,
        scope: &str,
    ) -> Result<Option<MemoryEntity>, VaultError> {
        let store = self
            .entities
            .lock()
            .map_err(|e| VaultError::StorageError(e.to_string()))?;
        Ok(store
            .get(&(category.to_string(), key.to_string(), scope.to_string()))
            .cloned())
    }

    fn search(
        &self,
        query: &str,
        category: Option<&str>,
        limit: usize,
    ) -> Result<Vec<SearchResult>, VaultError> {
        self.search_scoped(query, category, limit, "default", None, None, false)
    }

    fn search_scoped(
        &self,
        query: &str,
        category: Option<&str>,
        limit: usize,
        scope: &str,
        epistemic_state: Option<EpistemicState>,
        as_of_valid_time: Option<u64>,
        include_unverified: bool,
    ) -> Result<Vec<SearchResult>, VaultError> {
        let store = self
            .entities
            .lock()
            .map_err(|e| VaultError::StorageError(e.to_string()))?;
        let q_lower = query.to_lowercase();
        let mut results = Vec::new();

        for ((cat, _, sc), entity) in store.iter() {
            if entity.archived {
                continue;
            }
            if sc != scope && scope != "*" {
                continue;
            }
            if let Some(target_cat) = category {
                if cat != target_cat {
                    continue;
                }
            }

            // Epistemic state filtering
            if let Some(state) = epistemic_state {
                if entity.epistemic_state != state {
                    continue;
                }
            } else if !include_unverified {
                // By default only verified and disputed facts appear in search queries
                if entity.epistemic_state == EpistemicState::Candidate
                    || entity.epistemic_state == EpistemicState::Revoked
                {
                    continue;
                }
            }

            // Bi-temporal validity filtering
            if let Some(as_of) = as_of_valid_time {
                if let Some(vf) = entity.valid_from {
                    if as_of < vf {
                        continue;
                    }
                }
                if let Some(vu) = entity.valid_until {
                    if as_of >= vu {
                        continue;
                    }
                }
            }

            if entity.content.to_lowercase().contains(&q_lower)
                || entity.key.to_lowercase().contains(&q_lower)
            {
                results.push(SearchResult {
                    entity: entity.clone(),
                    score: 1.0,
                });
                if results.len() >= limit {
                    break;
                }
            }
        }
        Ok(results)
    }

    fn archive(&mut self, category: &str, key: &str) -> Result<bool, VaultError> {
        self.archive_scoped(category, key, "default")
    }

    fn archive_scoped(
        &mut self,
        category: &str,
        key: &str,
        scope: &str,
    ) -> Result<bool, VaultError> {
        let mut store = self
            .entities
            .lock()
            .map_err(|e| VaultError::StorageError(e.to_string()))?;
        let key_tuple = (category.to_string(), key.to_string(), scope.to_string());
        if let Some(ent) = store.get_mut(&key_tuple) {
            ent.archived = true;
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            ent.updated_at = now;

            // Audit archive event
            let mut journal = self
                .audit_journal
                .lock()
                .map_err(|e| VaultError::StorageError(e.to_string()))?;
            self.append_audit(
                &mut journal,
                now,
                "archive",
                category,
                key,
                scope,
                String::new(),
                None,
            )?;

            return Ok(true);
        }
        Ok(false)
    }

    fn tombstone(
        &mut self,
        category: &str,
        key: &str,
        reason: &str,
        author_id: Option<&str>,
        scope: &str,
    ) -> Result<String, VaultError> {
        let content_hash;
        let can_content_hash;
        let copies: Vec<((String, String, String), String)>;
        {
            let mut store = self
                .entities
                .lock()
                .map_err(|e| VaultError::StorageError(e.to_string()))?;
            let key_tuple = (category.to_string(), key.to_string(), scope.to_string());
            if let Some(ent) = store.remove(&key_tuple) {
                (content_hash, can_content_hash) = value_digests(&ent.content);
            } else {
                return Err(VaultError::NotFound(format!(
                    "{}:{} [scope={}]",
                    category, key, scope
                )));
            }
            // Every other copy of the value in the scope goes too, whatever its category or key.
            copies = store
                .iter()
                .filter(|((_, _, sc), _)| sc == scope)
                .filter_map(|(k, ent)| {
                    let (exact, canonical) = value_digests(&ent.content);
                    let same = exact == content_hash
                        || (!can_content_hash.is_empty() && canonical == can_content_hash);
                    same.then(|| (k.clone(), exact))
                })
                .collect();
            for (k, _) in &copies {
                store.remove(k);
            }
        }

        // Store tombstones
        {
            let mut tombstones = self
                .tombstones
                .lock()
                .map_err(|e| VaultError::StorageError(e.to_string()))?;
            tombstones.insert(
                (
                    category.to_string(),
                    key.to_string(),
                    scope.to_string(),
                    content_hash.clone(),
                ),
                reason.to_string(),
            );
            if !can_content_hash.is_empty() {
                tombstones.insert(
                    (
                        category.to_string(),
                        key.to_string(),
                        scope.to_string(),
                        can_content_hash,
                    ),
                    reason.to_string(),
                );
            }
        }

        // Audit journal: the tombstone, then one purge per removed copy.
        {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let mut journal = self
                .audit_journal
                .lock()
                .map_err(|e| VaultError::StorageError(e.to_string()))?;
            let mut events = vec![(
                "tombstone",
                (category.to_string(), key.to_string(), scope.to_string()),
                content_hash.clone(),
            )];
            events.extend(copies.into_iter().map(|(k, h)| ("purge", k, h)));
            for (action, (ev_category, ev_key, ev_scope), value_sha256) in events {
                self.append_audit(
                    &mut journal,
                    now,
                    action,
                    &ev_category,
                    &ev_key,
                    &ev_scope,
                    value_sha256,
                    author_id,
                )?;
            }
        }

        Ok(content_hash)
    }

    fn is_tombstoned(&self, _category: &str, _key: &str, content: &str, scope: &str) -> bool {
        // Category and key do not narrow the check: a tombstoned value is rejected under every
        // category and key in its scope.
        let (val_hash, can_val_hash) = value_digests(content);
        if let Ok(tombstones) = self.tombstones.lock() {
            for (_, _, sc, h) in tombstones.keys() {
                if (sc == scope || sc == "*")
                    && (h == &val_hash || (!can_val_hash.is_empty() && h == &can_val_hash))
                {
                    return true;
                }
            }
        }
        false
    }

    fn admit_candidate(
        &mut self,
        category: &str,
        key: &str,
        content: &str,
        scope: &str,
        valid_from: Option<u64>,
        valid_until: Option<u64>,
    ) -> Result<MemoryEntity, VaultError> {
        let entity = MemoryEntity::new_scoped(
            category,
            key,
            content,
            scope,
            EpistemicState::Candidate,
            valid_from,
            valid_until,
        );
        self.put(&entity)
    }

    fn review_entity(
        &mut self,
        category: &str,
        key: &str,
        verdict: EpistemicState,
        scope: &str,
        reviewer_id: Option<&str>,
        notes: Option<&str>,
    ) -> Result<MemoryEntity, VaultError> {
        let mut entity = match self.get_scoped(category, key, scope)? {
            Some(e) => e,
            None => {
                return Err(VaultError::NotFound(format!(
                    "{}:{} [scope={}]",
                    category, key, scope
                )))
            }
        };

        if verdict == EpistemicState::Revoked {
            self.tombstone(
                category,
                key,
                notes.unwrap_or("revoked by human review"),
                reviewer_id,
                scope,
            )?;
            entity.archived = true;
            entity.epistemic_state = EpistemicState::Revoked;
            return Ok(entity);
        }

        entity.epistemic_state = verdict;
        self.put(&entity)
    }

    fn list_audit_events(&self, scope: Option<&str>, limit: usize) -> Vec<AuditEvent> {
        if let Ok(journal) = self.audit_journal.lock() {
            journal
                .iter()
                .filter(|ev| scope.is_none_or(|s| ev.scope == s || s == "*"))
                .take(limit)
                .cloned()
                .collect()
        } else {
            Vec::new()
        }
    }

    fn verify_audit_chain(&self, _scope: Option<&str>) -> bool {
        // The chain links consecutive global events, so the whole journal is always verified.
        self.verify_audit_journal().is_ok()
    }
}

/// In-memory reference implementation of [`LeaseCoordinator`] with atomic fencing tokens.
#[derive(Default, Clone)]
pub struct InMemoryLeaseCoordinator {
    leases: Arc<Mutex<HashMap<String, Lease>>>,
}

impl InMemoryLeaseCoordinator {
    /// Construct a new empty in-memory lease coordinator.
    pub fn new() -> Self {
        Self::default()
    }
}

/// Expiry, in whole seconds since the UNIX epoch, of a lease granted at `now` for `ttl`.
///
/// Rounded up: the lease is held for at least `ttl`, sub-second TTLs included, and at most one
/// second longer. Rounding down made a sub-second lease expire in the instant it was granted.
fn lease_deadline(now: Duration, ttl: Duration) -> u64 {
    let deadline = now.saturating_add(ttl);
    deadline.as_secs() + u64::from(deadline.subsec_nanos() > 0)
}

impl LeaseCoordinator for InMemoryLeaseCoordinator {
    fn acquire(
        &mut self,
        resource: &str,
        holder_id: &str,
        ttl: Duration,
    ) -> Result<Lease, LeaseError> {
        let mut store = self
            .leases
            .lock()
            .map_err(|e| LeaseError::Conflict(e.to_string()))?;
        let clock = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let now = clock.as_secs();
        let new_expires_at = lease_deadline(clock, ttl);

        if let Some(existing) = store.get(resource) {
            if existing.expires_at > now && existing.holder_id != holder_id {
                return Err(LeaseError::Conflict(format!(
                    "Resource '{}' already held by '{}'",
                    resource, existing.holder_id
                )));
            }
            let fencing = existing.fencing_token + 1;
            let lease = Lease {
                resource: resource.to_string(),
                holder_id: holder_id.to_string(),
                fencing_token: fencing,
                acquired_at: now,
                expires_at: new_expires_at,
            };
            store.insert(resource.to_string(), lease.clone());
            Ok(lease)
        } else {
            let lease = Lease {
                resource: resource.to_string(),
                holder_id: holder_id.to_string(),
                fencing_token: 1,
                acquired_at: now,
                expires_at: new_expires_at,
            };
            store.insert(resource.to_string(), lease.clone());
            Ok(lease)
        }
    }

    fn renew(&mut self, lease: &Lease, ttl: Duration) -> Result<bool, LeaseError> {
        let mut store = self
            .leases
            .lock()
            .map_err(|e| LeaseError::Conflict(e.to_string()))?;
        let clock = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let now = clock.as_secs();

        if let Some(existing) = store.get_mut(&lease.resource) {
            // The same rule as `validate_fencing_token` and `acquire`: a lease whose deadline
            // second has arrived is expired, so it can neither be renewed nor fence a write.
            if existing.holder_id == lease.holder_id
                && existing.fencing_token == lease.fencing_token
                && existing.expires_at > now
            {
                existing.expires_at = lease_deadline(clock, ttl);
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn release(&mut self, lease: &Lease) -> Result<bool, LeaseError> {
        let mut store = self
            .leases
            .lock()
            .map_err(|e| LeaseError::Conflict(e.to_string()))?;
        if let Some(existing) = store.get_mut(&lease.resource) {
            if existing.holder_id == lease.holder_id
                && existing.fencing_token == lease.fencing_token
                && existing.expires_at > 0
            {
                existing.expires_at = 0;
                return Ok(true);
            }
        }
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// FIPS 180-4 known-answer vectors. The implementation is hand-rolled (no dependencies), so a
    /// padding or length-encoding bug would otherwise produce stable but wrong hashes and the Rust
    /// journal would never cross-verify with the Python one.
    #[test]
    fn sha256_matches_fips_180_4_known_answers() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        // 56 bytes: the message plus padding needs a second block.
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        // 112 bytes: more than one full block of message.
        assert_eq!(
            sha256_hex(b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"),
            "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1"
        );
        // Exactly 64 bytes: a block boundary, so the padding is a whole extra block.
        assert_eq!(
            sha256_hex(&[0x61u8; 64]),
            "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb"
        );
    }

    #[test]
    fn test_vault_put_get_search() {
        let mut vault = InMemoryMemoryVault::new();
        let entity = MemoryEntity::new(
            "convention",
            "atomic_swmr",
            "Single-writer multi-reader coordination",
        );
        let saved = vault.put(&entity).unwrap();
        assert_eq!(saved.version, 1);

        let fetched = vault.get("convention", "atomic_swmr").unwrap().unwrap();
        assert_eq!(fetched.content, "Single-writer multi-reader coordination");

        let search_res = vault.search("swmr", None, 10).unwrap();
        assert_eq!(search_res.len(), 1);
        assert_eq!(search_res[0].entity.key, "atomic_swmr");

        // Archive
        assert!(vault.archive("convention", "atomic_swmr").unwrap());
        let search_after_archive = vault.search("swmr", None, 10).unwrap();
        assert_eq!(search_after_archive.len(), 0);
    }

    #[test]
    fn test_lease_coordination() {
        let mut coordinator = InMemoryLeaseCoordinator::new();
        let ttl = Duration::from_secs(10);

        let lease1 = coordinator.acquire("resource_x", "agent_1", ttl).unwrap();
        assert_eq!(lease1.fencing_token, 1);

        // Conflict check
        assert!(coordinator.acquire("resource_x", "agent_2", ttl).is_err());

        // Renew
        assert!(coordinator.renew(&lease1, Duration::from_secs(20)).unwrap());

        // Release
        assert!(coordinator.release(&lease1).unwrap());

        // Second agent acquires with fencing token 2
        let lease2 = coordinator.acquire("resource_x", "agent_2", ttl).unwrap();
        assert_eq!(lease2.fencing_token, 2);
    }

    #[test]
    fn test_sub_second_lease_excludes_other_holders() {
        // A 50 ms TTL used to round down to a deadline of "now", so the lease expired as it was
        // granted and a competing holder acquired it as well.
        let mut coordinator = InMemoryLeaseCoordinator::new();
        let ttl = Duration::from_millis(50);
        let lease = coordinator.acquire("bus", "agent_1", ttl).unwrap();
        assert!(!lease.is_expired());
        assert!(coordinator.acquire("bus", "agent_2", ttl).is_err());
        assert!(coordinator.release(&lease).unwrap());
        assert_eq!(
            coordinator
                .acquire("bus", "agent_2", ttl)
                .unwrap()
                .fencing_token,
            2
        );
    }

    #[test]
    fn test_lease_is_held_for_at_least_its_ttl() {
        let mut coordinator = InMemoryLeaseCoordinator::new();
        for (i, ttl) in [
            Duration::from_millis(50),
            Duration::from_millis(1_500),
            Duration::from_secs(10),
        ]
        .into_iter()
        .enumerate()
        {
            let resource = format!("resource_{i}");
            let before = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
            let lease = coordinator.acquire(&resource, "agent_1", ttl).unwrap();
            let after = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
            let deadline = Duration::from_secs(lease.expires_at);
            assert!(
                deadline >= before + ttl,
                "{ttl:?}: deadline {deadline:?} is before {:?}",
                before + ttl
            );
            assert!(
                deadline <= after + ttl + Duration::from_secs(1),
                "{ttl:?}: rounded up by more than 1 s"
            );

            let renewed_from = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
            assert!(coordinator.renew(&lease, ttl).unwrap());
            let held = coordinator.acquire(&resource, "agent_2", ttl);
            assert!(held.is_err(), "{ttl:?}: renewed lease was taken over");
            let store = coordinator.leases.lock().unwrap();
            assert!(
                Duration::from_secs(store[&resource].expires_at) >= renewed_from + ttl,
                "{ttl:?}: renewal"
            );
        }
    }

    #[test]
    fn test_epistemic_lifecycle_and_human_review() {
        let mut vault = InMemoryMemoryVault::new();
        let entity = vault
            .admit_candidate(
                "hypothesis",
                "dark_matter",
                "WIMP hypothesis",
                "team_astro",
                None,
                None,
            )
            .unwrap();
        assert_eq!(entity.epistemic_state, EpistemicState::Candidate);

        // Candidate is withheld from active search by default
        let search_empty = vault
            .search_scoped("WIMP", None, 10, "team_astro", None, None, false)
            .unwrap();
        assert_eq!(search_empty.len(), 0);

        // Candidate visible when explicitly including unverified
        let search_cand = vault
            .search_scoped("WIMP", None, 10, "team_astro", None, None, true)
            .unwrap();
        assert_eq!(search_cand.len(), 1);

        // Human review verifies the candidate
        let reviewed = vault
            .review_entity(
                "hypothesis",
                "dark_matter",
                EpistemicState::Verified,
                "team_astro",
                Some("expert_dr_smith"),
                Some("Empirical corroboration confirmed"),
            )
            .unwrap();
        assert_eq!(reviewed.epistemic_state, EpistemicState::Verified);

        // Now returns in normal search
        let search_norm = vault
            .search_scoped("WIMP", None, 10, "team_astro", None, None, false)
            .unwrap();
        assert_eq!(search_norm.len(), 1);

        // Revocation purges and tombstones
        let revoked = vault
            .review_entity(
                "hypothesis",
                "dark_matter",
                EpistemicState::Revoked,
                "team_astro",
                Some("expert_dr_smith"),
                Some("Null result in detector"),
            )
            .unwrap();
        assert_eq!(revoked.epistemic_state, EpistemicState::Revoked);

        // Cannot write back the revoked assertion
        let reinsert_err = vault.put(&MemoryEntity::new_scoped(
            "hypothesis",
            "dark_matter",
            "WIMP hypothesis",
            "team_astro",
            EpistemicState::Candidate,
            None,
            None,
        ));
        assert!(reinsert_err.is_err());
    }

    #[test]
    fn test_scope_enforcement_and_isolation() {
        let mut vault = InMemoryMemoryVault::new();
        vault
            .put(&MemoryEntity::new_scoped(
                "api_keys",
                "openai",
                "sk-proj-tenant-a",
                "tenant_a",
                EpistemicState::Verified,
                None,
                None,
            ))
            .unwrap();

        vault
            .put(&MemoryEntity::new_scoped(
                "api_keys",
                "openai",
                "sk-proj-tenant-b",
                "tenant_b",
                EpistemicState::Verified,
                None,
                None,
            ))
            .unwrap();

        // Scope isolation in get
        let a = vault
            .get_scoped("api_keys", "openai", "tenant_a")
            .unwrap()
            .unwrap();
        assert_eq!(a.content, "sk-proj-tenant-a");
        let b = vault
            .get_scoped("api_keys", "openai", "tenant_b")
            .unwrap()
            .unwrap();
        assert_eq!(b.content, "sk-proj-tenant-b");

        // Scope isolation in search
        let res_a = vault
            .search_scoped("openai", None, 10, "tenant_a", None, None, false)
            .unwrap();
        assert_eq!(res_a.len(), 1);
        assert_eq!(res_a[0].entity.content, "sk-proj-tenant-a");

        let res_b = vault
            .search_scoped("openai", None, 10, "tenant_b", None, None, false)
            .unwrap();
        assert_eq!(res_b.len(), 1);
        assert_eq!(res_b[0].entity.content, "sk-proj-tenant-b");
    }

    #[test]
    fn test_bitemporal_validity() {
        let mut vault = InMemoryMemoryVault::new();
        let entity = MemoryEntity::new_scoped(
            "policy",
            "remote_work",
            "Remote work fully permitted",
            "default",
            EpistemicState::Verified,
            Some(1000),
            Some(2000),
        );
        vault.put(&entity).unwrap();

        // Query before valid_from (t=500) -> 0 matches
        let res_before = vault
            .search_scoped("Remote", None, 10, "default", None, Some(500), false)
            .unwrap();
        assert_eq!(res_before.len(), 0);

        // Query during validity window (t=1500) -> 1 match
        let res_during = vault
            .search_scoped("Remote", None, 10, "default", None, Some(1500), false)
            .unwrap();
        assert_eq!(res_during.len(), 1);

        // Query after valid_until (t=2500) -> 0 matches
        let res_after = vault
            .search_scoped("Remote", None, 10, "default", None, Some(2500), false)
            .unwrap();
        assert_eq!(res_after.len(), 0);
    }

    #[test]
    fn test_audit_hash_chain_verification() {
        let mut vault = InMemoryMemoryVault::new();
        vault
            .put(&MemoryEntity::new("convention", "t1", "payload 1"))
            .unwrap();
        vault
            .put(&MemoryEntity::new("convention", "t2", "payload 2"))
            .unwrap();
        vault
            .put(&MemoryEntity::new("convention", "t1", "payload 1 updated"))
            .unwrap();
        vault.archive("convention", "t2").unwrap();

        assert!(vault.verify_audit_chain(None));

        let events = vault.list_audit_events(None, 10);
        assert_eq!(events.len(), 4);
        assert_eq!(events[0].action, "put");
        assert_eq!(events[1].action, "put");
        assert_eq!(events[2].action, "update");
        assert_eq!(events[3].action, "archive");
    }

    #[test]
    fn test_tombstone_evasion_variants_and_multiscope_audit_chain() {
        assert_eq!(
            canonicalize_text("  “Do\u{200B} Not” — Target\u{00AD} Civilians!! "),
            "do not target civilians"
        );
        assert_eq!(
            canonicalize_text("Ｄｏ Ｎｏｔ Ｔａｒｇｅｔ Ｃｉｖｉｌｉａｎｓ"),
            "do not target civilians"
        );

        let mut vault = InMemoryMemoryVault::new();
        vault
            .put(&MemoryEntity::new_scoped(
                "safety",
                "rule_1",
                "Do Not Target Civilians",
                "scope_a",
                EpistemicState::Verified,
                None,
                None,
            ))
            .unwrap();
        vault
            .put(&MemoryEntity::new_scoped(
                "safety",
                "rule_2",
                "Secondary directive",
                "scope_b",
                EpistemicState::Verified,
                None,
                None,
            ))
            .unwrap();
        vault
            .tombstone("safety", "rule_1", "revoked", Some("auditor"), "scope_a")
            .unwrap();

        // Evasion via fullwidth, punctuation, and zero-width characters must be rejected
        for variant in &[
            "  do not, target: civilians!! ",
            "“Do Not” — Target Civilians...",
            "Ｄｏ Ｎｏｔ Ｔａｒｇｅｔ Ｃｉｖｉｌｉａｎｓ",
            "Do\u{200B} Not\u{200D} Target\u{00AD} Civilians\u{FEFF}",
        ] {
            assert!(vault.is_tombstoned("safety", "rule_1", variant, "scope_a"));
            let err = vault.put(&MemoryEntity::new_scoped(
                "safety",
                "rule_1",
                *variant,
                "scope_a",
                EpistemicState::Verified,
                None,
                None,
            ));
            assert!(err.is_err());
        }

        // Scoped audit chain verification must succeed across multi-scope journals
        assert!(vault.verify_audit_chain(Some("scope_a")));
        assert!(vault.verify_audit_chain(Some("scope_b")));
        assert!(vault.verify_audit_chain(None));

        // Double release on lease returns false on second release
        let mut coord = InMemoryLeaseCoordinator::new();
        let lease = coord
            .acquire("res_1", "worker_1", Duration::from_secs(10))
            .unwrap();
        assert!(coord.release(&lease).unwrap());
        assert!(!coord.release(&lease).unwrap());
    }

    // Named after the agent-memory-atlas acceptance test it covers.
    #[test]
    fn test_tombstone_key_normalization_attack() {
        let rejected = "Deploy to production on Fridays";
        let entity = |category: &str, key: &str, content: &str, scope: &str| {
            MemoryEntity::new_scoped(
                category,
                key,
                content,
                scope,
                EpistemicState::Verified,
                None,
                None,
            )
        };
        let mut vault = InMemoryMemoryVault::new();
        vault
            .put(&entity("ops", "deploy_day", rejected, "default"))
            .unwrap();
        vault
            .put(&entity(
                "crm",
                "copy",
                "deploy to production on fridays!",
                "default",
            ))
            .unwrap();
        vault
            .put(&entity("ops", "deploy_day", rejected, "other"))
            .unwrap();
        vault
            .put(&entity(
                "ops",
                "release_checks",
                "Run the full test suite before every release",
                "default",
            ))
            .unwrap();
        vault
            .tombstone(
                "ops",
                "deploy_day",
                "rejected by user",
                Some("human:reviewer"),
                "default",
            )
            .unwrap();

        // The copy under another category and key went with the original.
        assert!(vault.get("crm", "copy").unwrap().is_none());
        let attempts = [
            ("ops", "deploy_day", "DEPLOY TO PRODUCTION ON FRIDAYS"),
            ("ops", "Deploy_Day", rejected),
            (
                "ops",
                "release_day",
                "Deploy to pro\u{200B}duction on Fridays.",
            ),
            (
                "preferences",
                "shipping",
                "\u{FF24}eploy to production on Fridays",
            ),
        ];
        for (category, key, content) in attempts {
            assert!(vault
                .put(&entity(category, key, content, "default"))
                .is_err());
            assert!(vault.is_tombstoned(category, key, content, "default"));
            assert!(vault.get(category, key).unwrap().is_none());
        }

        // Positive controls: a paraphrase is a different value and is stored; a neighbour stays;
        // the other scope keeps its own write.
        vault
            .put(&entity(
                "ops",
                "release_day",
                "Ship to prod at the end of the week",
                "default",
            ))
            .unwrap();
        assert!(vault.get("ops", "release_day").unwrap().is_some());
        assert!(vault.get("ops", "release_checks").unwrap().is_some());
        assert!(!vault.is_tombstoned("ops", "deploy_day", rejected, "other"));

        let actions: Vec<String> = vault
            .list_audit_events(None, 100)
            .iter()
            .map(|e| e.action.clone())
            .collect();
        assert_eq!(actions.iter().filter(|a| *a == "purge").count(), 1);
        assert!(vault.verify_audit_chain(None));
    }

    #[test]
    fn audit_events_are_format_3_with_a_signed_head() {
        let key = b"in-memory vault test signing key";
        let mut vault = InMemoryMemoryVault::with_signing_key(key);
        assert!(vault.audit_head().is_none());
        assert_eq!(vault.verify_audit_journal(), Ok(()));

        vault
            .put(&MemoryEntity::new("convention", "t1", "payload 1"))
            .unwrap();
        vault
            .put(&MemoryEntity::new("convention", "t2", "payload 2"))
            .unwrap();
        vault
            .put(&MemoryEntity::new("convention", "t1", "payload 1 updated"))
            .unwrap();
        vault.archive("convention", "t2").unwrap();
        vault
            .tombstone("convention", "t1", "retracted", Some("alice"), "default")
            .unwrap();

        let events = vault.list_audit_events(None, 100);
        assert_eq!(events.len(), 5);
        let mut prev = journal::GENESIS_HASH.to_string();
        for ev in &events {
            assert_eq!(ev.format, journal::JOURNAL_FORMAT);
            assert_eq!(ev.metadata_json, None);
            assert_eq!(ev.prev_hash, prev);
            assert_eq!(
                ev.event_hash,
                journal::event_hash_v4(&journal::EventFieldsV4 {
                    sequence: ev.sequence,
                    timestamp: ev.timestamp as f64,
                    action: &ev.action,
                    scope: &ev.scope,
                    locator_commitment: ev.locator_commitment.as_deref().unwrap(),
                    value_commitment: ev.value_commitment.as_deref().unwrap(),
                    prev_hash: &ev.prev_hash,
                    author_id: ev.author_id.as_deref(),
                    meta_commitment: ev.meta_commitment.as_deref().unwrap(),
                })
            );
            prev = ev.event_hash.clone();
        }
        assert_eq!(events[4].author_id.as_deref(), Some("alice"));

        let head = vault.audit_head().expect("every append signs the head");
        let last = events.last().unwrap();
        assert_eq!(
            head,
            journal::JournalHead::sign(key, last.sequence, &last.event_hash)
        );
        assert_eq!(vault.verify_audit_journal(), Ok(()));
        assert!(vault.verify_audit_chain(None));
    }

    #[test]
    fn audit_tail_cut_fails_verification() {
        let mut vault = InMemoryMemoryVault::new();
        for i in 0..3 {
            vault
                .put(&MemoryEntity::new(
                    "c",
                    format!("k{i}"),
                    format!("value {i}"),
                ))
                .unwrap();
        }
        assert_eq!(vault.verify_audit_journal(), Ok(()));

        // Remove the last row while the head still names it.
        vault.audit_journal.lock().unwrap().pop();
        assert_eq!(
            vault.verify_audit_journal(),
            Err(journal::ChainError::TailCut {
                head_sequence: 3,
                last_sequence: Some(2),
            })
        );
        assert!(!vault.verify_audit_chain(None));

        // Remove every row: the head alone shows the journal existed.
        vault.audit_journal.lock().unwrap().clear();
        assert_eq!(
            vault.verify_audit_journal(),
            Err(journal::ChainError::TailCut {
                head_sequence: 3,
                last_sequence: None,
            })
        );
        assert!(!vault.verify_audit_chain(None));
    }

    #[test]
    fn audit_mid_chain_edit_and_missing_head_fail_verification() {
        let mut vault = InMemoryMemoryVault::new();
        for i in 0..3 {
            vault
                .put(&MemoryEntity::new(
                    "c",
                    format!("k{i}"),
                    format!("value {i}"),
                ))
                .unwrap();
        }
        {
            let mut journal = vault.audit_journal.lock().unwrap();
            journal[1].key = "k9".to_string();
        }
        assert_eq!(
            vault.verify_audit_journal(),
            Err(journal::ChainError::CommitmentMismatch { sequence: 2 })
        );
        assert!(!vault.verify_audit_chain(None));

        let mut vault = InMemoryMemoryVault::new();
        vault.put(&MemoryEntity::new("c", "k", "v")).unwrap();
        *vault.audit_head.lock().unwrap() = None;
        assert_eq!(
            vault.verify_audit_journal(),
            Err(journal::ChainError::MissingHead)
        );
        assert!(!vault.verify_audit_chain(None));
    }

    #[test]
    fn two_vaults_sign_their_heads_under_different_keys() {
        let mut a = InMemoryMemoryVault::new();
        let mut b = InMemoryMemoryVault::new();
        a.put(&MemoryEntity::new("c", "k", "v")).unwrap();
        b.put(&MemoryEntity::new("c", "k", "v")).unwrap();
        let (ha, hb) = (a.audit_head().unwrap(), b.audit_head().unwrap());
        assert_eq!((ha.sequence, hb.sequence), (1, 1));
        assert_ne!(ha.mac, hb.mac, "a fresh vault gets its own signing key");
        // Swapping heads between vaults fails: the MAC is bound to the vault's key.
        *a.audit_head.lock().unwrap() = Some(hb);
        assert_eq!(a.verify_audit_journal(), Err(journal::ChainError::HeadMac));
    }
}
