//! A keyed pseudorandom function, the one interface the key-derivation functions of SP 800-108 (`kbkdf`) and
//! IKEv2 `prf+` (`ikeprf`) are written against.
//!
//! [`HmacPrf`] is HMAC over any [`Hash`] of the crate. Another PRF (AES-CMAC for the CMAC KDFs, `PRF_AES128_CMAC` of
//! IKEv2) implements [`Prf`] where that primitive lives, and every derivation then takes it unchanged.

#![allow(
    clippy::doc_markdown,
    reason = "algorithm and standard names (BLAKE2b, KMAC128, prf+, PBKDF2) are prose, not code"
)]

use crate::ct;
use crate::hash::{Hash, MAX_OUTPUT_LEN};
use crate::hmac::Hmac;

/// A pseudorandom function with its key already set.
///
/// An implementation overwrites what it holds of the key when dropped (best effort, see [`ct`]) and must not leak the
/// key or the data in an error or a `Debug`.
pub trait Prf {
    /// Set by this crate's own PRFs, for the FIPS mode, with the self-tests the PRF rests on; an implementation outside
    /// the crate cannot set it.
    #[cfg(feature = "fips-mode")]
    #[doc(hidden)]
    fn module_prf(&self) -> Option<crate::fips::ModuleHash> {
        None
    }

    /// The output size in octets, at most [`MAX_OUTPUT_LEN`].
    fn output_len(&self) -> usize;

    /// `PRF(key, parts[0] || parts[1] || ...)` into `out`, whose length is exactly [`Prf::output_len`].
    fn compute(&self, parts: &[&[u8]], out: &mut [u8]);
}

/// HMAC (RFC 2104) over `H`, keyed once, as a [`Prf`].
#[derive(Clone)]
pub struct HmacPrf<H: Hash> {
    keyed: Hmac<H>,
}

impl<H: Hash> HmacPrf<H> {
    /// Key the PRF. As [`Hmac::new`]: any key length, including none, outside the FIPS mode.
    #[must_use]
    pub fn new(key: &[u8]) -> Self {
        Self {
            keyed: Hmac::new(key),
        }
    }
}

impl<H: Hash> HmacPrf<H> {
    /// [`HmacPrf::new`] without the gate of the FIPS mode: for that mode's own self-tests and derivations.
    pub(crate) fn new_unchecked(key: &[u8]) -> Self {
        Self {
            keyed: Hmac::new_unchecked(key),
        }
    }
}

impl<H: Hash> Prf for HmacPrf<H> {
    #[cfg(feature = "fips-mode")]
    fn module_prf(&self) -> Option<crate::fips::ModuleHash> {
        H::MODULE_HASH
    }

    fn output_len(&self) -> usize {
        H::OUTPUT_LEN
    }

    fn compute(&self, parts: &[&[u8]], out: &mut [u8]) {
        let mut m = self.keyed.clone();
        for p in parts {
            m.update(p);
        }
        let tag = m.finalize_wiping_unchecked();
        out.copy_from_slice(tag.as_bytes());
    }
}

/// One output block of a [`Prf`], in a buffer that is wiped when it goes out of scope.
pub(crate) fn block() -> ct::Secret<[u8; MAX_OUTPUT_LEN]> {
    ct::Secret::new([0u8; MAX_OUTPUT_LEN])
}

#[cfg(all(test, feature = "sha2"))]
mod tests {
    use super::*;
    use crate::sha2::Sha256;

    /// A PRF output block comes in a guard, and `compute` agrees with HMAC over the concatenated parts.
    #[test]
    fn compute_is_hmac_of_the_parts() {
        let prf = HmacPrf::<Sha256>::new(b"key");
        let mut out = [0u8; 32];
        prf.compute(&[b"ab", b"", b"cd"], &mut out);
        assert_eq!(out, Hmac::<Sha256>::mac(b"key", b"abcd").as_bytes());
        let before = ct::observe::nonzero_drops();
        drop({
            let mut b = block();
            b[..32].copy_from_slice(&out);
            b
        });
        assert_eq!(ct::observe::nonzero_drops() - before, 1);
    }
}
