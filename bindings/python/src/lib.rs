//! `kibisis_native`: the kibisis Rust crate for Python.
//!
//! Leases: [`kibisis::file_lease::FileLeaseCoordinator`] behind a `#[pyclass]`, one lock file and one state
//! file per resource under a directory, so every process (and every language) that opens the directory
//! sees the same lease. Journal: the format-3 hash functions and the chain verifier, so the Python vault
//! and the Rust verifier hash and judge byte for byte alike without a second implementation.
//!
//! No call here can panic into Python: a bad `ttl_seconds` is a `ValueError`, and the coordinator sits
//! behind a mutex, so concurrent calls on one `FileLeaseCoordinator` from several threads wait their turn
//! instead of failing with "Already borrowed".
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use pyo3::create_exception;
use pyo3::exceptions::{PyException, PyOSError, PyRuntimeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use pyo3::types::PyDict;

use kibisis::journal::{self, EventFields, JournalHead};
use kibisis::FileLeaseCoordinator as Inner;
use kibisis::{AuditEvent, Lease as InnerLease, LeaseCoordinator, LeaseError};

create_exception!(
    kibisis_native,
    LeaseConflict,
    PyException,
    "The resource is held by another holder."
);

fn map_err(e: LeaseError) -> PyErr {
    match e {
        LeaseError::Conflict(m) => LeaseConflict::new_err(m),
        LeaseError::Expired(m) | LeaseError::InvalidToken(m) => PyValueError::new_err(m),
    }
}

fn ttl(seconds: f64) -> PyResult<Duration> {
    if !(seconds.is_finite() && seconds > 0.0) {
        return Err(PyValueError::new_err(
            "ttl_seconds must be a positive, finite number",
        ));
    }
    // `Duration::from_secs_f64` panics past u64::MAX seconds; the checked form reports it instead.
    Duration::try_from_secs_f64(seconds)
        .map_err(|e| PyValueError::new_err(format!("ttl_seconds {seconds} is out of range: {e}")))
}

/// A lease record: `resource`, `holder_id`, `fencing_token`, `acquired_at`, `expires_at` (whole seconds).
#[pyclass(name = "Lease", frozen, get_all)]
#[derive(Clone)]
pub struct PyLease {
    pub resource: String,
    pub holder_id: String,
    pub fencing_token: u64,
    pub acquired_at: u64,
    pub expires_at: u64,
}

impl From<InnerLease> for PyLease {
    fn from(l: InnerLease) -> Self {
        Self {
            resource: l.resource,
            holder_id: l.holder_id,
            fencing_token: l.fencing_token,
            acquired_at: l.acquired_at,
            expires_at: l.expires_at,
        }
    }
}

impl PyLease {
    fn inner(&self) -> InnerLease {
        InnerLease {
            resource: self.resource.clone(),
            holder_id: self.holder_id.clone(),
            fencing_token: self.fencing_token,
            acquired_at: self.acquired_at,
            expires_at: self.expires_at,
        }
    }
}

#[pymethods]
impl PyLease {
    #[new]
    fn new(
        resource: String,
        holder_id: String,
        fencing_token: u64,
        acquired_at: u64,
        expires_at: u64,
    ) -> Self {
        Self {
            resource,
            holder_id,
            fencing_token,
            acquired_at,
            expires_at,
        }
    }

    fn __repr__(&self) -> String {
        format!(
            "Lease(resource={:?}, holder_id={:?}, fencing_token={}, acquired_at={}, expires_at={})",
            self.resource, self.holder_id, self.fencing_token, self.acquired_at, self.expires_at
        )
    }
}

/// Set once the backend has computed a SHA-256 known answer in this process.
static BACKEND_READY: AtomicBool = AtomicBool::new(false);

/// Raises `RuntimeError` when the backend cannot hash. Hashing in the crate is infallible and
/// panics when OpenSSL has no SHA-256 to offer (`fips` build, for example `fips=yes` with the
/// FIPS provider not loaded); the functions here that hash call this first. A pass is remembered,
/// a failure is asked again on the next call.
fn backend_ready() -> PyResult<()> {
    if BACKEND_READY.load(Ordering::Relaxed) {
        return Ok(());
    }
    kibisis::backend::self_check().map_err(|e| {
        PyRuntimeError::new_err(format!(
            "the cryptographic backend cannot compute SHA-256: {e}"
        ))
    })?;
    BACKEND_READY.store(true, Ordering::Relaxed);
    Ok(())
}

/// File-backed lease coordinator: `FileLeaseCoordinator(dir)`.
///
/// Every method takes `&self` and locks the inner coordinator for the call, outside the GIL, so threads
/// sharing one object block on each other rather than raising.
#[pyclass(name = "FileLeaseCoordinator")]
pub struct PyFileLeaseCoordinator {
    inner: Mutex<Inner>,
}

impl PyFileLeaseCoordinator {
    /// Run `f` on the inner coordinator under its mutex. A thread that panicked while holding the
    /// mutex (which no code path does) would poison it; the state is still usable, so recover it.
    fn with_inner<T>(&self, f: impl FnOnce(&mut Inner) -> T) -> T {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        f(&mut guard)
    }
}

#[pymethods]
impl PyFileLeaseCoordinator {
    #[new]
    fn new(dir: String) -> PyResult<Self> {
        backend_ready()?; // lock file names are SHA-256 digests
        Inner::new(&dir)
            .map(|inner| Self {
                inner: Mutex::new(inner),
            })
            .map_err(|e| PyOSError::new_err(e.to_string()))
    }

    /// The directory holding the lock and state files.
    fn dir(&self) -> String {
        self.with_inner(|inner| inner.dir().display().to_string())
    }

    /// Acquire `resource` for `holder_id` for `ttl_seconds`; raises `LeaseConflict` while another holder has it.
    /// The same holder re-acquiring gets the next fencing token.
    fn acquire(
        &self,
        py: Python<'_>,
        resource: &str,
        holder_id: &str,
        ttl_seconds: f64,
    ) -> PyResult<PyLease> {
        let ttl = ttl(ttl_seconds)?;
        py.detach(|| self.with_inner(|inner| inner.acquire(resource, holder_id, ttl)))
            .map(PyLease::from)
            .map_err(map_err)
    }

    /// Extend the lease if `holder_id` still holds it with the same fencing token; `False` otherwise.
    fn renew(&self, py: Python<'_>, lease: &PyLease, ttl_seconds: f64) -> PyResult<bool> {
        let ttl = ttl(ttl_seconds)?;
        let l = lease.inner();
        py.detach(|| self.with_inner(|inner| inner.renew(&l, ttl)))
            .map_err(map_err)
    }

    /// Release the lease if it is held with the same fencing token; `False` otherwise.
    fn release(&self, py: Python<'_>, lease: &PyLease) -> PyResult<bool> {
        let l = lease.inner();
        py.detach(|| self.with_inner(|inner| inner.release(&l)))
            .map_err(map_err)
    }

    /// The current record for `resource` (expired and released ones included), or `None`.
    fn get_lease(&self, py: Python<'_>, resource: &str) -> PyResult<Option<PyLease>> {
        py.detach(|| self.with_inner(|inner| inner.get_lease(resource)))
            .map(|o| o.map(PyLease::from))
            .map_err(map_err)
    }

    /// `True` if `holder_id` holds an unexpired lease on `resource` with exactly `fencing_token`.
    fn validate_fencing_token(
        &self,
        py: Python<'_>,
        resource: &str,
        holder_id: &str,
        fencing_token: u64,
    ) -> PyResult<bool> {
        py.detach(|| {
            self.with_inner(|inner| {
                inner.validate_fencing_token(resource, holder_id, fencing_token)
            })
        })
        .map_err(map_err)
    }
}

/// One journal row as `verify_chain` takes it: a dict with `sequence`, `timestamp` (a whole number of
/// seconds, int or float: the crate's `AuditEvent` keeps seconds as `u64`), `action`, `category`, `key`,
/// `scope`, `value_sha256`, `prev_hash`, `event_hash`, `author_id` (or None), `metadata_json` (canonical
/// JSON text, or None) and `format`.
fn audit_event_from_py(row: &Bound<'_, PyAny>) -> PyResult<AuditEvent> {
    let get = |name: &str| row.get_item(name);
    let ts_obj = get("timestamp")?;
    if ts_obj.is_instance_of::<pyo3::types::PyBool>() {
        return Err(PyValueError::new_err(
            "timestamp must be a non-negative whole number of seconds, not bool",
        ));
    }
    let timestamp: u64 = if let Ok(ts_int) = ts_obj.extract::<u64>() {
        ts_int
    } else {
        let ts_f = ts_obj.extract::<f64>()?;
        // 2^64 is the first f64 >= u64::MAX + 1; casting it with `as u64` would saturate silently.
        const TWO_POW_64: f64 = 18446744073709551616.0;
        if !(ts_f.is_finite() && (0.0..TWO_POW_64).contains(&ts_f) && ts_f.fract() == 0.0) {
            return Err(PyValueError::new_err(format!(
                "timestamp {ts_f} is not a whole number of seconds in u64 range; the crate's \
                 journal rows keep seconds as u64, so this row cannot be verified natively"
            )));
        }
        ts_f as u64
    };
    let opt_str = |name: &str| -> PyResult<Option<String>> {
        let v = get(name)?;
        if v.is_none() {
            Ok(None)
        } else {
            v.extract::<String>().map(Some)
        }
    };
    let opt_str_maybe = |name: &str| -> PyResult<Option<String>> {
        match row.get_item(name) {
            Ok(v) if !v.is_none() => v.extract::<String>().map(Some),
            _ => Ok(None),
        }
    };
    let redacted = match row.get_item("redacted") {
        Ok(v) if !v.is_none() => {
            if let Ok(b) = v.extract::<bool>() {
                b
            } else {
                v.extract::<i64>()? != 0
            }
        }
        _ => false,
    };
    Ok(AuditEvent {
        sequence: get("sequence")?.extract()?,
        timestamp,
        action: get("action")?.extract()?,
        category: get("category")?.extract()?,
        key: get("key")?.extract()?,
        scope: get("scope")?.extract()?,
        value_sha256: get("value_sha256")?.extract()?,
        prev_hash: get("prev_hash")?.extract()?,
        event_hash: get("event_hash")?.extract()?,
        author_id: opt_str("author_id")?,
        metadata_json: opt_str("metadata_json")?,
        format: get("format")?.extract()?,
        commitment_salt: opt_str_maybe("commitment_salt")?,
        locator_commitment: opt_str_maybe("locator_commitment")?,
        value_commitment: opt_str_maybe("value_commitment")?,
        meta_commitment: opt_str_maybe("meta_commitment")?,
        redacted,
    })
}

/// Verify a format 3 journal the way the crate does (`kibisis::journal::verify_chain_with`).
///
/// `events` is a list of row dicts (see `audit_event_from_py`), `head` a dict with `sequence`,
/// `event_hash` and `mac` or None. Returns None when the chain is sound, else the crate's reason as
/// text, so a Python verifier can be checked against it row for row. `head_required` is the rule for a
/// keyed vault whose journal has held a row: no head is a failure even with no rows left. Rows must
/// carry whole-second timestamps (ValueError otherwise); a Python vault's journal, whose timestamps
/// are fractional, is verified by `kibisis._vault_audit.ChainVerifier`, which hashes through this
/// module's `event_hash_v3` and applies the same rules.
#[pyfunction]
#[pyo3(signature = (events, head, signing_key, head_required=false))]
fn verify_chain(
    events: &Bound<'_, PyAny>,
    head: Option<&Bound<'_, PyAny>>,
    signing_key: &[u8],
    head_required: bool,
) -> PyResult<Option<String>> {
    backend_ready()?;
    let mut rows = Vec::new();
    for row in events.try_iter()? {
        rows.push(audit_event_from_py(&row?)?);
    }
    let head = match head {
        None => None,
        Some(h) if h.is_none() => None,
        Some(h) => Some(JournalHead {
            sequence: h.get_item("sequence")?.extract()?,
            event_hash: h.get_item("event_hash")?.extract()?,
            mac: h.get_item("mac")?.extract()?,
        }),
    };
    Ok(
        journal::verify_chain_with(&rows, head.as_ref(), signing_key, head_required)
            .err()
            .map(|e| e.to_string()),
    )
}

/// Format-3 event hash (see `kibisis::journal::event_hash_v3`).
#[pyfunction]
#[pyo3(signature = (sequence, timestamp, action, category, key, scope, value_sha256, prev_hash, author_id=None, metadata_json=None))]
#[allow(clippy::too_many_arguments)]
fn event_hash_v3(
    sequence: u64,
    timestamp: f64,
    action: &str,
    category: &str,
    key: &str,
    scope: &str,
    value_sha256: &str,
    prev_hash: &str,
    author_id: Option<&str>,
    metadata_json: Option<&str>,
) -> PyResult<String> {
    backend_ready()?;
    Ok(journal::event_hash_v3(&EventFields {
        sequence,
        timestamp,
        action,
        category,
        key,
        scope,
        value_sha256,
        prev_hash,
        author_id,
        metadata_json,
    }))
}

/// Version-1 head MAC (see `kibisis::journal::head_mac_v1`).
///
/// Raises `RuntimeError` only in a build with the `fips` feature, when the active OpenSSL
/// provider refuses the signing key; nothing is computed in its place.
#[pyfunction]
fn head_mac_v1(signing_key: &[u8], sequence: u64, event_hash: &str) -> PyResult<String> {
    journal::try_head_mac_v1(signing_key, sequence, event_hash)
        .map_err(|e| PyRuntimeError::new_err(e.to_string()))
}

/// AES-256-GCM encryption with the 96-bit IV generated inside the OpenSSL provider; returns
/// `(iv, ciphertext, tag)`. Present only in a build with the `fips` feature. `aad` of `None` and
/// of empty bytes are the same. Raises `ValueError` for a key that is not 32 bytes and
/// `RuntimeError` when OpenSSL refuses.
#[cfg(feature = "fips")]
#[pyfunction]
#[pyo3(signature = (key, plaintext, aad=None))]
fn aes256_gcm_seal_generated_iv<'py>(
    py: Python<'py>,
    key: &[u8],
    plaintext: &[u8],
    aad: Option<&[u8]>,
) -> PyResult<(
    Bound<'py, PyBytes>,
    Bound<'py, PyBytes>,
    Bound<'py, PyBytes>,
)> {
    if key.len() != 32 {
        return Err(PyValueError::new_err(format!(
            "AES-256-GCM needs a 32-byte key, got {} bytes",
            key.len()
        )));
    }
    let sealed = kibisis::backend::aes256_gcm_seal_generated_iv(key, plaintext, aad)
        .map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
    Ok((
        PyBytes::new(py, &sealed.iv),
        PyBytes::new(py, &sealed.ciphertext),
        PyBytes::new(py, &sealed.tag),
    ))
}

/// Which cryptographic implementation this extension calls and what it reports: `backend`
/// (`"rust"`, or `"openssl"` when built with the `fips` feature), `openssl_version`,
/// `fips_enabled` (OpenSSL's default properties require FIPS), `sha256_provider`, and
/// `fips_provider_active` (the three together: an OpenSSL build, FIPS required, and the provider
/// named `fips` answering for SHA-256).
#[pyfunction]
fn crypto_backend(py: Python<'_>) -> PyResult<Bound<'_, PyDict>> {
    let info = kibisis::backend::info();
    let out = PyDict::new(py);
    out.set_item("backend", info.name)?;
    out.set_item("openssl_version", info.openssl_version.as_deref())?;
    out.set_item("fips_enabled", info.fips_enabled)?;
    out.set_item("sha256_provider", info.sha256_provider.as_deref())?;
    out.set_item("fips_provider_active", info.fips_provider_active())?;
    Ok(out)
}

/// Format-4 salted commitment to `(scope, category, key)`.
#[pyfunction]
fn locator_commitment_v4(
    salt_hex: &str,
    scope: &str,
    category: &str,
    key: &str,
) -> PyResult<String> {
    backend_ready()?;
    journal::locator_commitment_v4(salt_hex, scope, category, key).map_err(PyValueError::new_err)
}

/// Format-4 salted commitment to `value_sha256`.
#[pyfunction]
fn value_commitment_v4(salt_hex: &str, value_sha256: &str) -> PyResult<String> {
    backend_ready()?;
    journal::value_commitment_v4(salt_hex, value_sha256).map_err(PyValueError::new_err)
}

/// Format-4 salted commitment to canonical `metadata_json` (`{}` when None).
#[pyfunction]
#[pyo3(signature = (salt_hex, metadata_json=None))]
fn meta_commitment_v4(salt_hex: &str, metadata_json: Option<&str>) -> PyResult<String> {
    backend_ready()?;
    journal::meta_commitment_v4(salt_hex, metadata_json).map_err(PyValueError::new_err)
}

/// Format-4 event hash over committed fields (see `kibisis::journal::event_hash_v4`).
#[pyfunction]
#[pyo3(signature = (sequence, timestamp, action, scope, locator_commitment, value_commitment, prev_hash, author_id=None, meta_commitment=""))]
#[allow(clippy::too_many_arguments)]
fn event_hash_v4(
    sequence: u64,
    timestamp: f64,
    action: &str,
    scope: &str,
    locator_commitment: &str,
    value_commitment: &str,
    prev_hash: &str,
    author_id: Option<&str>,
    meta_commitment: &str,
) -> PyResult<String> {
    backend_ready()?;
    Ok(journal::event_hash_v4(&journal::EventFieldsV4 {
        sequence,
        timestamp,
        action,
        scope,
        locator_commitment,
        value_commitment,
        prev_hash,
        author_id,
        meta_commitment,
    }))
}

/// Canonical domain-separated bytes signed for a legacy-row redaction record.
#[pyfunction]
#[pyo3(signature = (sequence, original_format, original_event_hash, incident_id, author_id=None))]
fn redaction_payload_v1<'py>(
    py: Python<'py>,
    sequence: u64,
    original_format: u8,
    original_event_hash: &str,
    incident_id: &str,
    author_id: Option<&str>,
) -> PyResult<Bound<'py, PyBytes>> {
    backend_ready()?;
    let bytes = journal::redaction_payload_v1(
        sequence,
        original_format,
        original_event_hash,
        incident_id,
        author_id,
    );
    Ok(PyBytes::new(py, &bytes))
}

/// Version-1 legacy-row redaction HMAC-SHA256 hex under `signing_key`.
#[pyfunction]
#[pyo3(signature = (signing_key, sequence, original_format, original_event_hash, incident_id, author_id=None))]
fn redaction_mac_v1(
    signing_key: &[u8],
    sequence: u64,
    original_format: u8,
    original_event_hash: &str,
    incident_id: &str,
    author_id: Option<&str>,
) -> PyResult<String> {
    backend_ready()?;
    journal::try_redaction_mac_v1(
        signing_key,
        sequence,
        original_format,
        original_event_hash,
        incident_id,
        author_id,
    )
    .map_err(|e| PyRuntimeError::new_err(e.to_string()))
}

/// SHA-256 hex of the canonical metadata JSON (`{}` for none).
#[pyfunction]
#[pyo3(signature = (metadata_json=None))]
fn metadata_digest(metadata_json: Option<&str>) -> PyResult<String> {
    backend_ready()?;
    Ok(journal::metadata_digest(metadata_json))
}

/// Version of the kibisis crate this extension was built from.
#[pyfunction]
fn crate_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[pymodule]
fn kibisis_native(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<PyLease>()?;
    m.add_class::<PyFileLeaseCoordinator>()?;
    m.add("LeaseConflict", m.py().get_type::<LeaseConflict>())?;
    m.add_function(wrap_pyfunction!(event_hash_v3, m)?)?;
    m.add_function(wrap_pyfunction!(event_hash_v4, m)?)?;
    m.add_function(wrap_pyfunction!(locator_commitment_v4, m)?)?;
    m.add_function(wrap_pyfunction!(value_commitment_v4, m)?)?;
    m.add_function(wrap_pyfunction!(meta_commitment_v4, m)?)?;
    m.add_function(wrap_pyfunction!(redaction_payload_v1, m)?)?;
    m.add_function(wrap_pyfunction!(redaction_mac_v1, m)?)?;
    m.add_function(wrap_pyfunction!(head_mac_v1, m)?)?;
    m.add_function(wrap_pyfunction!(metadata_digest, m)?)?;
    m.add_function(wrap_pyfunction!(verify_chain, m)?)?;
    m.add_function(wrap_pyfunction!(crate_version, m)?)?;
    m.add_function(wrap_pyfunction!(crypto_backend, m)?)?;
    #[cfg(feature = "fips")]
    m.add_function(wrap_pyfunction!(aes256_gcm_seal_generated_iv, m)?)?;
    m.add("JOURNAL_FORMAT", journal::JOURNAL_FORMAT)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::ttl;
    use std::time::Duration;

    /// `ttl` must never reach `Duration::from_secs_f64`'s panic: every bad input is an `Err`.
    #[test]
    fn ttl_rejects_out_of_range_and_non_positive_values_without_panicking() {
        pyo3::Python::initialize();
        for bad in [
            0.0,
            -1.0,
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
            1e300,
            f64::MAX,
        ] {
            assert!(ttl(bad).is_err(), "{bad} must be refused");
        }
        assert_eq!(ttl(1.5).unwrap(), Duration::from_secs_f64(1.5));
        assert_eq!(ttl(3600.0).unwrap(), Duration::from_secs(3600));
    }
}
