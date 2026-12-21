//! The hash-function trait shared by SHA-1, the SHA-2 family, HMAC, HKDF and the TLS 1.2 PRF.

use crate::ct;
use core::fmt;

/// The largest block size of any hash in this crate (the rate of SHA3-224, 144 octets; SHA-384 and SHA-512 have 128).
pub const MAX_BLOCK_LEN: usize = 144;

/// The largest output size of any hash in this crate (SHA-512).
pub const MAX_OUTPUT_LEN: usize = 64;

/// A hash value held in a fixed buffer.
///
/// A digest can be secret (an HMAC tag, an HKDF output), so it is overwritten on drop (best effort,
/// see [`ct`]), `Debug` shows only its length, and equality is constant-time.
#[derive(Clone)]
pub struct Digest {
    buf: [u8; MAX_OUTPUT_LEN],
    len: usize,
}

impl Digest {
    /// Build a digest from `bytes`. Internal callers only; `bytes.len()` is at most [`MAX_OUTPUT_LEN`].
    pub(crate) fn from_bytes(bytes: &[u8]) -> Self {
        let mut buf = [0u8; MAX_OUTPUT_LEN];
        buf[..bytes.len()].copy_from_slice(bytes);
        Self {
            buf,
            len: bytes.len(),
        }
    }

    /// The digest octets.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }

    /// The number of octets.
    #[must_use]
    pub fn len(&self) -> usize {
        self.len
    }

    /// True when the digest has no octets (never the case for a real hash).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl AsRef<[u8]> for Digest {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl PartialEq for Digest {
    fn eq(&self, other: &Self) -> bool {
        ct::eq(self.as_bytes(), other.as_bytes())
    }
}

impl Eq for Digest {}

impl fmt::Debug for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Digest({} bytes, redacted)", self.len)
    }
}

impl Drop for Digest {
    fn drop(&mut self) {
        ct::zeroize(&mut self.buf);
    }
}

/// A streaming hash function.
///
/// Implementations overwrite their internal state when dropped (best effort, see [`ct`]) because the
/// absorbed data may be a key.
pub trait Hash: Clone {
    /// The block size in octets (the HMAC key-padding size).
    const BLOCK_LEN: usize;
    /// The output size in octets.
    const OUTPUT_LEN: usize;

    /// Set by this crate's approved hashes, for the FIPS mode; an implementation outside the crate cannot set it.
    #[cfg(feature = "fips-mode")]
    #[doc(hidden)]
    const MODULE_HASH: Option<crate::fips::ModuleHash> = None;

    /// How a policy names this hash; only this crate's hashes whose lengths another hash shares set it.
    #[doc(hidden)]
    const IDENTITY: crate::policy::HashIdentity = crate::policy::HashIdentity::ByLengths;

    /// A fresh hash state.
    #[must_use]
    fn new() -> Self;

    /// Absorb `data`.
    fn update(&mut self, data: &[u8]);

    /// Finish and return the digest.
    #[must_use]
    fn finalize(self) -> Digest;

    /// Finish in place, return the digest and leave `self` a fresh state, as [`Hash::new`] makes it.
    ///
    /// Unlike [`Hash::finalize`] this does not move the hasher, so a hasher that absorbed a key or a seed ends up wiped
    /// where the caller keeps it, whatever copies the compiler makes of a by-value argument. This crate's hashes
    /// override it; the provided body moves the old state out and finishes that, which wipes the copy it finishes but
    /// not the place it was moved from.
    #[must_use]
    fn finalize_reset(&mut self) -> Digest {
        core::mem::replace(self, Self::new()).finalize()
    }

    /// Hash `data` in one call.
    #[must_use]
    fn digest(data: &[u8]) -> Digest {
        let mut h = Self::new();
        h.update(data);
        h.finalize_reset()
    }
}

/// Block buffering shared by the Merkle-Damgard hashes in this crate.
#[derive(Clone)]
pub(crate) struct Block<const N: usize> {
    buf: [u8; N],
    used: usize,
    total: u128,
}

impl<const N: usize> Block<N> {
    pub(crate) const fn new() -> Self {
        Self {
            buf: [0; N],
            used: 0,
            total: 0,
        }
    }

    /// Absorb `data`. `compress` receives a run of whole blocks (a multiple of `N` octets): either the
    /// internal buffer, or the longest block-aligned prefix of `data`, straight from the caller's slice.
    pub(crate) fn update(&mut self, mut data: &[u8], mut compress: impl FnMut(&[u8])) {
        self.total = self.total.wrapping_add(data.len() as u128);
        if self.used > 0 {
            let take = (N - self.used).min(data.len());
            self.buf[self.used..self.used + take].copy_from_slice(&data[..take]);
            self.used += take;
            data = &data[take..];
            if self.used == N {
                compress(&self.buf);
                self.used = 0;
            }
        }
        let whole = data.len() - data.len() % N;
        if whole > 0 {
            compress(&data[..whole]);
            data = &data[whole..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.used = data.len();
        }
    }

    /// Pad (0x80, zeros, big-endian bit length in the last `len_bytes` octets) and compress.
    pub(crate) fn finish(&mut self, len_bytes: usize, mut compress: impl FnMut(&[u8])) {
        let bits = self.total.wrapping_mul(8).to_be_bytes();
        self.buf[self.used] = 0x80;
        self.used += 1;
        if self.used > N - len_bytes {
            self.buf[self.used..].fill(0);
            compress(&self.buf);
            self.used = 0;
        }
        self.buf[self.used..N - len_bytes].fill(0);
        self.buf[N - len_bytes..].copy_from_slice(&bits[16 - len_bytes..]);
        compress(&self.buf);
        ct::zeroize(&mut self.buf);
        self.used = 0;
        // a finished block is a fresh one
        self.total = 0;
    }
}

impl<const N: usize> Drop for Block<N> {
    fn drop(&mut self) {
        ct::zeroize(&mut self.buf);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    impl<const N: usize> Block<N> {
        /// Whether this is what [`Block::new`] makes: nothing buffered, nothing counted, every octet zero.
        pub(crate) fn is_fresh(&self) -> bool {
            self.used == 0 && self.total == 0 && self.buf.iter().all(|&b| b == 0)
        }
    }

    /// The provided `finalize_reset` (a hash outside this module's overrides) gives the digest and a fresh state.
    #[cfg(feature = "md5")]
    #[test]
    fn the_provided_finalize_reset_gives_the_digest_and_a_fresh_state() {
        use crate::md5::Md5;
        let mut h = Md5::new();
        h.update(b"abc");
        let want = Md5::digest(b"abc");
        assert_eq!(h.finalize_reset(), want);
        assert_eq!(h.finalize_reset(), Md5::digest(b""));
    }
}
