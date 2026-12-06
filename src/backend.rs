//! SHA-256 and HMAC-SHA256, the two primitives the journal and the lease files use.
//!
//! Two implementations sit behind one interface, chosen at compile time:
//!
//! - **Default build:** the crate's own SHA-256 (no dependencies) and RFC 2104 HMAC over it.
//! - **`fips` feature:** both are calls into the system OpenSSL 3 `libcrypto` through its EVP
//!   interface, which takes the implementation from whichever provider the host has made the
//!   default. The library is linked dynamically and never vendored, so on a host in FIPS mode the
//!   operations run in that host's OpenSSL FIPS provider. This crate does not load or select a
//!   provider; [`info`] reports which one answered.
//!
//! Both give the same bytes for the same input. They differ only where the active provider
//! refuses an operation (a FIPS provider may refuse an HMAC key it considers too short): the
//! `fips` build then reports [`BackendError`] and computes nothing in its place.

/// A backend operation did not produce a result; the text says why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackendError(pub String);

impl std::fmt::Display for BackendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for BackendError {}

/// Which implementation this build calls, and what it found at run time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CryptoBackendInfo {
    /// `"rust"` (default build) or `"openssl"` (`fips` feature).
    pub name: &'static str,
    /// Version string of the linked OpenSSL library; `None` in the default build.
    pub openssl_version: Option<String>,
    /// True when OpenSSL's default property query for the default library context has
    /// `fips=yes`, which is what a FIPS-mode host sets. Always false in the default build.
    pub fips_enabled: bool,
    /// Name of the OpenSSL provider that supplies SHA-256 to this process (`"fips"`,
    /// `"default"`, ...); `None` in the default build or when the lookup fails.
    pub sha256_provider: Option<String>,
}

impl CryptoBackendInfo {
    /// True when this is the `fips` build, OpenSSL's default properties require FIPS, and the
    /// provider that answers for SHA-256 is the one named `fips`.
    pub fn fips_provider_active(&self) -> bool {
        self.name == "openssl"
            && self.fips_enabled
            && self.sha256_provider.as_deref() == Some("fips")
    }
}

/// The crate's own SHA-256 (FIPS 180-4). The default build's implementation; the `fips` build
/// keeps it only to test that OpenSSL returns the same digests.
#[cfg(any(not(feature = "fips"), test))]
pub(crate) fn sha256_rust(input: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let k: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    let bit_len = (input.len() as u64) * 8;
    let mut msg = input.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0x00);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let mut a = h[0];
        let mut b = h[1];
        let mut c = h[2];
        let mut d = h[3];
        let mut e = h[4];
        let mut f = h[5];
        let mut g = h[6];
        let mut h_var = h[7];

        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h_var
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(k[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h_var = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(h_var);
    }

    let mut out = [0u8; 32];
    for (chunk, val) in out.chunks_exact_mut(4).zip(h) {
        chunk.copy_from_slice(&val.to_be_bytes());
    }
    out
}

/// RFC 2104 HMAC over [`sha256_rust`].
#[cfg(any(not(feature = "fips"), test))]
pub(crate) fn hmac_sha256_rust(key: &[u8], message: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut block = [0u8; BLOCK];
    if key.len() > BLOCK {
        block[..32].copy_from_slice(&sha256_rust(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Vec::with_capacity(BLOCK + message.len());
    inner.extend(block.iter().map(|b| b ^ 0x36));
    inner.extend_from_slice(message);
    let inner_hash = sha256_rust(&inner);
    let mut outer = Vec::with_capacity(BLOCK + 32);
    outer.extend(block.iter().map(|b| b ^ 0x5c));
    outer.extend_from_slice(&inner_hash);
    sha256_rust(&outer)
}

#[cfg(not(feature = "fips"))]
mod imp {
    use super::{BackendError, CryptoBackendInfo};

    pub fn sha256(input: &[u8]) -> [u8; 32] {
        super::sha256_rust(input)
    }

    pub fn hmac_sha256(key: &[u8], message: &[u8]) -> Result<[u8; 32], BackendError> {
        Ok(super::hmac_sha256_rust(key, message))
    }

    pub fn self_check() -> Result<(), BackendError> {
        Ok(())
    }

    pub fn info() -> CryptoBackendInfo {
        CryptoBackendInfo {
            name: "rust",
            openssl_version: None,
            fips_enabled: false,
            sha256_provider: None,
        }
    }
}

#[cfg(feature = "fips")]
mod imp {
    use super::{BackendError, CryptoBackendInfo};
    use openssl::hash::{hash, MessageDigest};
    use std::ffi::CStr;
    use std::os::raw::c_char;

    /// SHA-256("abc"), FIPS 180-4 appendix B.1.
    const SHA256_ABC: [u8; 32] = [
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22,
        0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00,
        0x15, 0xad,
    ];

    pub fn self_check() -> Result<(), BackendError> {
        let digest = hash(MessageDigest::sha256(), b"abc").map_err(|e| {
            BackendError(format!(
                "no loaded OpenSSL provider offers SHA-256 under the default properties: {e}"
            ))
        })?;
        if digest[..] != SHA256_ABC {
            return Err(BackendError(
                "OpenSSL returned a wrong SHA-256 digest for a known input".to_string(),
            ));
        }
        Ok(())
    }

    /// SHA-256 through `EVP_Digest`. The EVP interface is the one that reaches a provider;
    /// OpenSSL's older `SHA256_*` functions compute the digest in `libcrypto` itself and would
    /// bypass a FIPS provider, so they are not used.
    ///
    /// Panics when no loaded provider offers SHA-256 under OpenSSL's default properties (for
    /// example `fips=yes` with the FIPS provider not loaded); [`super::self_check`] reports that
    /// state as an error.
    pub fn sha256(input: &[u8]) -> [u8; 32] {
        let digest = hash(MessageDigest::sha256(), input)
            .unwrap_or_else(|e| panic!("OpenSSL offers no SHA-256 to this process: {e}"));
        <[u8; 32]>::try_from(&digest[..]).expect("SHA-256 digest is 32 bytes")
    }

    /// Frees an `EVP_MAC` and its context on every path out of [`hmac_sha256`].
    struct Mac {
        mac: *mut openssl_sys::EVP_MAC,
        ctx: *mut openssl_sys::EVP_MAC_CTX,
    }

    impl Drop for Mac {
        fn drop(&mut self) {
            // SAFETY: both pointers came from OpenSSL (or are null, which the free functions
            // accept) and are freed exactly once, here.
            unsafe {
                openssl_sys::EVP_MAC_CTX_free(self.ctx);
                openssl_sys::EVP_MAC_free(self.mac);
            }
        }
    }

    /// HMAC-SHA256 through the `EVP_MAC` interface, which OpenSSL 3 serves from the provider's
    /// HMAC implementation. (`EVP_DigestSign` with an HMAC key reaches the same code but cannot
    /// take an empty key, which HMAC allows and the journal's test vectors include.)
    pub fn hmac_sha256(key: &[u8], message: &[u8]) -> Result<[u8; 32], BackendError> {
        let fail = |step: &str| {
            BackendError(format!(
                "OpenSSL refused HMAC-SHA256 with a {}-byte key ({step}): {}",
                key.len(),
                openssl::error::ErrorStack::get()
            ))
        };
        openssl_sys::init();
        let mut out = [0u8; 32];
        let mut written: usize = 0;
        // SAFETY: every pointer handed to OpenSSL is valid for the length given with it and
        // outlives the call. `digest` and the parameter array live until the end of this block,
        // past `EVP_MAC_init`, which copies what it needs. An empty slice's pointer is non-null,
        // which is what OpenSSL requires to set a zero-length key.
        unsafe {
            let mut state = Mac {
                mac: openssl_sys::EVP_MAC_fetch(
                    std::ptr::null_mut(),
                    c"HMAC".as_ptr(),
                    std::ptr::null(),
                ),
                ctx: std::ptr::null_mut(),
            };
            if state.mac.is_null() {
                return Err(fail("fetch"));
            }
            state.ctx = openssl_sys::EVP_MAC_CTX_new(state.mac);
            if state.ctx.is_null() {
                return Err(fail("context"));
            }
            let mut digest = *b"SHA256\0";
            let params = [
                OSSL_PARAM_construct_utf8_string(
                    c"digest".as_ptr(),
                    digest.as_mut_ptr().cast::<c_char>(),
                    0,
                ),
                openssl_sys::OSSL_PARAM_construct_end(),
            ];
            if openssl_sys::EVP_MAC_init(state.ctx, key.as_ptr(), key.len(), params.as_ptr()) != 1 {
                return Err(fail("init"));
            }
            if openssl_sys::EVP_MAC_update(state.ctx, message.as_ptr(), message.len()) != 1 {
                return Err(fail("update"));
            }
            if openssl_sys::EVP_MAC_final(state.ctx, out.as_mut_ptr(), &mut written, out.len()) != 1
            {
                return Err(fail("final"));
            }
        }
        if written != out.len() {
            return Err(BackendError(format!(
                "HMAC-SHA256 output is {written} bytes, expected 32"
            )));
        }
        Ok(out)
    }

    extern "C" {
        fn EVP_MD_get0_provider(
            md: *const openssl_sys::EVP_MD,
        ) -> *const openssl_sys::OSSL_PROVIDER;
        fn OSSL_PROVIDER_get0_name(prov: *const openssl_sys::OSSL_PROVIDER) -> *const c_char;
        fn OSSL_PARAM_construct_utf8_string(
            key: *const c_char,
            buf: *mut c_char,
            bsize: usize,
        ) -> openssl_sys::OSSL_PARAM;
        fn EVP_CIPHER_CTX_get_updated_iv(
            ctx: *mut openssl_sys::EVP_CIPHER_CTX,
            buf: *mut std::ffi::c_void,
            len: usize,
        ) -> std::os::raw::c_int;
    }

    /// Frees a fetched cipher and its context on every path out of [`aes256_gcm_seal`].
    struct Aead {
        cipher: *mut openssl_sys::EVP_CIPHER,
        ctx: *mut openssl_sys::EVP_CIPHER_CTX,
    }

    impl Drop for Aead {
        fn drop(&mut self) {
            // SAFETY: both pointers came from OpenSSL (or are null, which the free functions
            // accept) and are freed exactly once, here.
            unsafe {
                openssl_sys::EVP_CIPHER_CTX_free(self.ctx);
                openssl_sys::EVP_CIPHER_free(self.cipher);
            }
        }
    }

    /// AES-256-GCM encryption with the 96-bit IV generated inside the OpenSSL provider.
    ///
    /// The cipher is initialised with a key and a null IV. OpenSSL's GCM implementation then
    /// draws the IV from the provider's own random generator when encryption starts, and the IV
    /// is read back afterwards. An IV handed in by the caller is the other way to use GCM, and
    /// the one a FIPS provider's policy can mark as a non-approved service; this function never
    /// passes one.
    pub fn aes256_gcm_seal(
        key: &[u8],
        plaintext: &[u8],
        aad: Option<&[u8]>,
    ) -> Result<super::SealedAead, BackendError> {
        if key.len() != 32 {
            return Err(BackendError(format!(
                "AES-256-GCM needs a 32-byte key, got {} bytes",
                key.len()
            )));
        }
        let too_long = |what: &str| BackendError(format!("{what} is too long for one GCM call"));
        let plaintext_len =
            std::os::raw::c_int::try_from(plaintext.len()).map_err(|_| too_long("plaintext"))?;
        let aad_len = std::os::raw::c_int::try_from(aad.map_or(0, <[u8]>::len))
            .map_err(|_| too_long("associated data"))?;
        let fail = |step: &str| {
            BackendError(format!(
                "OpenSSL refused AES-256-GCM encryption with a generated IV ({step}): {}",
                openssl::error::ErrorStack::get()
            ))
        };
        openssl_sys::init();
        let mut sealed = super::SealedAead {
            iv: [0u8; 12],
            ciphertext: vec![0u8; plaintext.len()],
            tag: [0u8; 16],
        };
        // SAFETY: every pointer handed to OpenSSL is valid for the length given with it and
        // outlives the call. GCM is a stream mode, so an update writes exactly as many bytes as
        // it reads and the final call writes none; `ciphertext` has room for all of them and
        // `block` takes anything a final call might still write.
        unsafe {
            let mut state = Aead {
                cipher: openssl_sys::EVP_CIPHER_fetch(
                    std::ptr::null_mut(),
                    c"AES-256-GCM".as_ptr(),
                    std::ptr::null(),
                ),
                ctx: std::ptr::null_mut(),
            };
            if state.cipher.is_null() {
                return Err(fail("fetch"));
            }
            state.ctx = openssl_sys::EVP_CIPHER_CTX_new();
            if state.ctx.is_null() {
                return Err(fail("context"));
            }
            // Key set, IV left null: the provider generates it.
            if openssl_sys::EVP_EncryptInit_ex(
                state.ctx,
                state.cipher,
                std::ptr::null_mut(),
                key.as_ptr(),
                std::ptr::null(),
            ) != 1
            {
                return Err(fail("init"));
            }
            let mut written: std::os::raw::c_int = 0;
            if let Some(aad) = aad.filter(|a| !a.is_empty()) {
                if openssl_sys::EVP_EncryptUpdate(
                    state.ctx,
                    std::ptr::null_mut(),
                    &mut written,
                    aad.as_ptr(),
                    aad_len,
                ) != 1
                {
                    return Err(fail("associated data"));
                }
            }
            if !plaintext.is_empty() {
                if openssl_sys::EVP_EncryptUpdate(
                    state.ctx,
                    sealed.ciphertext.as_mut_ptr(),
                    &mut written,
                    plaintext.as_ptr(),
                    plaintext_len,
                ) != 1
                {
                    return Err(fail("update"));
                }
                if written != plaintext_len {
                    return Err(BackendError(format!(
                        "AES-256-GCM wrote {written} bytes for {plaintext_len} bytes of plaintext"
                    )));
                }
            }
            let mut block = [0u8; 32];
            if openssl_sys::EVP_EncryptFinal_ex(state.ctx, block.as_mut_ptr(), &mut written) != 1 {
                return Err(fail("final"));
            }
            if written != 0 {
                return Err(BackendError(format!(
                    "AES-256-GCM wrote {written} unexpected bytes at the end"
                )));
            }
            if openssl_sys::EVP_CIPHER_CTX_ctrl(
                state.ctx,
                openssl_sys::EVP_CTRL_GCM_GET_TAG,
                sealed.tag.len() as std::os::raw::c_int,
                sealed.tag.as_mut_ptr().cast(),
            ) != 1
            {
                return Err(fail("tag"));
            }
            if EVP_CIPHER_CTX_get_updated_iv(
                state.ctx,
                sealed.iv.as_mut_ptr().cast(),
                sealed.iv.len(),
            ) != 1
            {
                return Err(fail("reading the generated IV"));
            }
        }
        Ok(sealed)
    }

    /// Name of the provider an explicit fetch of SHA-256 resolves to under the default library
    /// context and its default properties: the same lookup [`sha256`] makes.
    fn sha256_provider() -> Option<String> {
        // SAFETY: `EVP_MD_fetch` returns an owned `EVP_MD` or null. The provider pointer and its
        // name are borrowed from that `EVP_MD` and stay valid until `EVP_MD_free`; the name is
        // copied out before the free.
        unsafe {
            let md = openssl_sys::EVP_MD_fetch(
                std::ptr::null_mut(),
                c"SHA256".as_ptr(),
                std::ptr::null(),
            );
            if md.is_null() {
                // The failed fetch left entries on the thread's error queue.
                let _ = openssl::error::ErrorStack::get();
                return None;
            }
            let provider = EVP_MD_get0_provider(md);
            let name = if provider.is_null() {
                None
            } else {
                let raw = OSSL_PROVIDER_get0_name(provider);
                (!raw.is_null()).then(|| CStr::from_ptr(raw).to_string_lossy().into_owned())
            };
            openssl_sys::EVP_MD_free(md);
            name
        }
    }

    pub fn info() -> CryptoBackendInfo {
        openssl_sys::init();
        // SAFETY: a null library context selects the default one; the call only reads it.
        let fips_enabled = unsafe {
            openssl_sys::EVP_default_properties_is_fips_enabled(std::ptr::null_mut()) == 1
        };
        CryptoBackendInfo {
            name: "openssl",
            openssl_version: Some(openssl::version::version().to_string()),
            fips_enabled,
            sha256_provider: sha256_provider(),
        }
    }
}

pub(crate) use imp::{hmac_sha256, sha256};

/// What [`aes256_gcm_seal_generated_iv`] returns: the IV the provider generated, the ciphertext
/// (same length as the plaintext) and the 16-byte tag.
#[cfg(feature = "fips")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedAead {
    pub iv: [u8; 12],
    pub ciphertext: Vec<u8>,
    pub tag: [u8; 16],
}

/// AES-256-GCM encryption through the system OpenSSL, with the 96-bit IV generated inside the
/// provider instead of supplied by the caller. Only in a build with the `fips` feature: the
/// default build has no OpenSSL to ask.
///
/// The result opens with any AES-256-GCM implementation given the same key, IV, associated data
/// and tag. With a random 96-bit IV, one key must not seal more than 2^32 messages (SP 800-38D).
#[cfg(feature = "fips")]
pub fn aes256_gcm_seal_generated_iv(
    key: &[u8],
    plaintext: &[u8],
    aad: Option<&[u8]>,
) -> Result<SealedAead, BackendError> {
    imp::aes256_gcm_seal(key, plaintext, aad)
}

/// Which implementation this build calls and what the linked library reports. In the `fips`
/// build this queries OpenSSL each time it is called.
pub fn info() -> CryptoBackendInfo {
    imp::info()
}

/// Whether the backend can hash at all. Always `Ok` in the default build. In the `fips` build
/// it computes one SHA-256 known answer through OpenSSL and returns an error when no loaded
/// provider offers SHA-256 under the default properties, or when the answer is wrong. Hashing
/// is infallible in this crate's API and panics in that state, so the Python extension calls
/// this before it hashes.
pub fn self_check() -> Result<(), BackendError> {
    imp::self_check()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn unhex(text: &str) -> Vec<u8> {
        (0..text.len() / 2)
            .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).expect("hex digit"))
            .collect()
    }

    /// The compiled backend and the crate's own implementation agree on inputs around every
    /// block boundary. In the default build the two are the same function; in the `fips` build
    /// this compares OpenSSL with it.
    #[test]
    fn self_check_passes_where_sha256_is_offered() {
        assert_eq!(self_check(), Ok(()));
    }

    #[test]
    fn backend_sha256_matches_the_crates_own() {
        let data: Vec<u8> = (0..300u32)
            .map(|i| (i.wrapping_mul(37) % 251) as u8)
            .collect();
        for len in [0, 1, 55, 56, 57, 63, 64, 65, 119, 120, 127, 128, 129, 300] {
            assert_eq!(
                sha256(&data[..len]),
                sha256_rust(&data[..len]),
                "length {len}"
            );
        }
    }

    /// RFC 4231 test cases 1, 2, 3, 4, 6 and 7 for HMAC-SHA256: (key, data, mac). Case 5 is a
    /// truncated MAC and is left out. Keys shorter than 14 bytes are checked against the crate's
    /// own implementation always, and against the backend only if the backend accepts the key (a
    /// FIPS provider may refuse it).
    const RFC4231: [(&str, &str, &str); 6] = [
        (
            "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
            "4869205468657265",
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
        ),
        (
            "4a656665",
            "7768617420646f2079612077616e7420666f72206e6f7468696e673f",
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
        ),
        (
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd\
dddddddddddddddddddd",
            "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe",
        ),
        (
            "0102030405060708090a0b0c0d0e0f10111213141516171819",
            "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\
cdcdcdcdcdcdcdcdcdcd",
            "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b",
        ),
        (
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\
aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\
aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\
aaaaaaaaaaaaaaaaaaaaaa",
            "54657374205573696e67204c6172676572205468616e20426c6f636b2d53697a65204b6579202d20\
48617368204b6579204669727374",
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
        ),
        (
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\
aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\
aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\
aaaaaaaaaaaaaaaaaaaaaa",
            "5468697320697320612074657374207573696e672061206c6172676572207468616e20626c6f636b\
2d73697a65206b657920616e642061206c6172676572207468616e20626c6f636b2d73697a652064\
6174612e20546865206b6579206e6565647320746f20626520686173686564206265666f72652062\
65696e6720757365642062792074686520484d414320616c676f726974686d2e",
            "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2",
        ),
    ];

    #[test]
    fn hmac_sha256_matches_rfc4231() {
        for (key, data, mac) in RFC4231 {
            let (key, data) = (unhex(key), unhex(data));
            assert_eq!(hex(&hmac_sha256_rust(&key, &data)), mac);
            match hmac_sha256(&key, &data) {
                Ok(out) => assert_eq!(hex(&out), mac),
                Err(error) => {
                    assert!(
                        cfg!(feature = "fips") && key.len() < 14,
                        "backend refused a {}-byte key: {error}",
                        key.len()
                    );
                }
            }
        }
    }

    /// HMAC allows an empty key and a key longer than the block. Where the backend accepts the
    /// key it must agree with the crate's own implementation.
    #[test]
    fn hmac_sha256_handles_empty_and_long_keys_and_empty_messages() {
        let long_key = [0x5au8; 200];
        let cases: [(&[u8], &[u8]); 5] = [
            (b"", b""),
            (b"", b"message"),
            (&long_key[..64], b""),
            (&long_key[..65], b"message"),
            (&long_key, b"message"),
        ];
        for (key, message) in cases {
            match hmac_sha256(key, message) {
                Ok(out) => assert_eq!(
                    out,
                    hmac_sha256_rust(key, message),
                    "{}-byte key",
                    key.len()
                ),
                Err(error) => assert!(
                    cfg!(feature = "fips") && key.len() < 14,
                    "backend refused a {}-byte key: {error}",
                    key.len()
                ),
            }
        }
    }

    /// The sealed output opens with OpenSSL's ordinary AES-256-GCM decryption under the IV the
    /// provider generated; the IV is new on every call; a changed tag, IV or associated data does
    /// not open.
    #[cfg(feature = "fips")]
    #[test]
    fn generated_iv_seal_opens_and_never_repeats_an_iv() {
        use openssl::symm::{decrypt_aead, Cipher};
        let key = [0x11u8; 32];
        let cases: [(&[u8], Option<&[u8]>); 4] = [
            (b"", None),
            (b"", Some(b"aad only")),
            (b"one block of text", None),
            (&[0xabu8; 1000], Some(b"entry aad")),
        ];
        let mut ivs = std::collections::HashSet::new();
        for (plaintext, aad) in cases {
            for _ in 0..8 {
                let sealed = aes256_gcm_seal_generated_iv(&key, plaintext, aad).expect("seal");
                assert_eq!(sealed.ciphertext.len(), plaintext.len());
                assert!(ivs.insert(sealed.iv), "IV repeated");
                assert_ne!(sealed.iv, [0u8; 12]);
                let aad_bytes = aad.unwrap_or(b"");
                let open = |iv: &[u8], aad: &[u8], tag: &[u8]| {
                    decrypt_aead(
                        Cipher::aes_256_gcm(),
                        &key,
                        Some(iv),
                        aad,
                        &sealed.ciphertext,
                        tag,
                    )
                };
                assert_eq!(
                    open(&sealed.iv, aad_bytes, &sealed.tag).expect("open"),
                    plaintext
                );
                let mut bad = sealed.tag;
                bad[0] ^= 1;
                assert!(open(&sealed.iv, aad_bytes, &bad).is_err());
                let mut bad_iv = sealed.iv;
                bad_iv[11] ^= 1;
                assert!(open(&bad_iv, aad_bytes, &sealed.tag).is_err());
                assert!(open(&sealed.iv, b"other aad", &sealed.tag).is_err());
            }
        }
        assert_eq!(ivs.len(), 32);
        assert!(aes256_gcm_seal_generated_iv(&[0u8; 16], b"x", None).is_err());
    }

    #[test]
    fn info_names_the_compiled_backend() {
        let info = info();
        if cfg!(feature = "fips") {
            assert_eq!(info.name, "openssl");
            assert!(info.openssl_version.is_some());
            assert!(info.sha256_provider.is_some());
        } else {
            assert_eq!(info.name, "rust");
            assert!(info.openssl_version.is_none());
            assert!(!info.fips_enabled);
            assert!(!info.fips_provider_active());
        }
    }
}
