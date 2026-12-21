//! HMAC (RFC 2104), generic over [`Hash`].
//!
//! The keyed inner and outer states are computed once in [`Hmac::new`], so a keyed value can be
//! cloned cheaply for each message (HKDF-Expand and the TLS 1.2 PRF do this). Key-derived state is
//! overwritten on drop, best effort (see [`crate::ct`]).
//!
//! <!-- example: hmac sha256 rfc4231 -->
//! # Example
//!
//! HMAC-SHA-256 of `Hi There` under a 20-octet key of `0x0b` (RFC 4231 section 4.2, test case 1), in one call and then
//! verified in constant time. The example needs the `sha2` feature as well.
//!
//! ```
//! # #[cfg(feature = "sha2")]
//! # {
//! use cryptokit::hmac::Hmac;
//! use cryptokit::sha2::Sha256;
//! # fn hex(s: &str) -> Vec<u8> {
//! #     let digits: Vec<u8> = s.bytes().filter(u8::is_ascii_hexdigit).collect();
//! #     digits
//! #         .chunks(2)
//! #         .map(|p| u8::from_str_radix(core::str::from_utf8(p).unwrap(), 16).unwrap())
//! #         .collect()
//! # }
//!
//! let key = [0x0b_u8; 20];
//! let want = hex("b0344c61d8db38535ca8afceaf0bf12b 881dc200c9833da726e9376c2e32cff7");
//! assert_eq!(Hmac::<Sha256>::mac(&key, b"Hi There").as_bytes(), &want[..]);
//!
//! // Streaming, then a constant-time comparison; a wrong tag (or a wrong length) is simply `false`.
//! let mut mac = Hmac::<Sha256>::new(&key);
//! mac.update(b"Hi ");
//! mac.update(b"There");
//! assert!(mac.verify(&want));
//! assert!(!Hmac::<Sha256>::new(&key).verify(&want));
//! # }
//! ```

use crate::ct;
use crate::hash::{Digest, Hash, MAX_BLOCK_LEN};

/// A keyed HMAC state.
#[derive(Clone)]
pub struct Hmac<H: Hash> {
    inner: H,
    outer: H,
    /// Keyed by [`Hmac::new`] with under 112 bits: the mode refuses to finish it, also when it was keyed before.
    #[cfg(feature = "fips-mode")]
    short_key: bool,
}

impl<H: Hash> Hmac<H> {
    /// Key an HMAC. Keys longer than the block size are hashed first; shorter keys are zero-padded
    /// (RFC 2104, section 2). Any key length is accepted, including none.
    #[must_use]
    pub fn new(key: &[u8]) -> Self {
        #[cfg(feature = "fips-mode")]
        match H::MODULE_HASH {
            Some(hash) => crate::fips::assert(hash.0),
            None => crate::fips::forbid("FIPS mode: HMAC needs an approved hash of this crate"),
        }
        #[cfg(feature = "fips-mode")]
        crate::fips::forbid_unless(
            key.len() >= 14,
            "FIPS mode: an HMAC key is at least 112 bits",
        );
        #[cfg(feature = "fips-mode")]
        crate::fips::assert(crate::fips::needs::HMAC);
        #[cfg(feature = "fips-mode")]
        return Self {
            short_key: key.len() < 14,
            ..Self::new_unchecked(key)
        };
        #[cfg(not(feature = "fips-mode"))]
        Self::new_unchecked(key)
    }

    /// [`new`] without the gate of the FIPS mode: for that mode's own self-tests and checks.
    pub(crate) fn new_unchecked(key: &[u8]) -> Self {
        let block_len = H::BLOCK_LEN;
        let mut pad = [0u8; MAX_BLOCK_LEN];
        if key.len() > block_len {
            let mut h = H::new();
            h.update(key);
            let d = h.finalize_reset();
            pad[..d.len()].copy_from_slice(d.as_bytes());
        } else {
            pad[..key.len()].copy_from_slice(key);
        }
        for b in &mut pad[..block_len] {
            *b ^= 0x36;
        }
        let mut inner = H::new();
        inner.update(&pad[..block_len]);
        // Turn the ipad into the opad: (k ^ 0x36) ^ (0x36 ^ 0x5c) = k ^ 0x5c.
        for b in &mut pad[..block_len] {
            *b ^= 0x36 ^ 0x5c;
        }
        let mut outer = H::new();
        outer.update(&pad[..block_len]);
        ct::zeroize(&mut pad);
        Self {
            inner,
            outer,
            #[cfg(feature = "fips-mode")]
            short_key: false,
        }
    }

    /// Absorb message data.
    pub fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    /// Finish and return the tag.
    #[must_use]
    pub fn finalize(mut self) -> Digest {
        self.finalize_wiping()
    }

    /// Finish where the value is and return the tag, without moving the keyed state, and wipe that state.
    ///
    /// [`Hmac::finalize`] takes `self` by value, and a by-value argument may be copied by the compiler: the place it was
    /// moved from then keeps the keyed block and the absorbed message. This does not move anything. Afterwards both
    /// hash states are fresh and unkeyed: the value holds no key material and must not be used for another tag (it
    /// would compute a plain hash of what is absorbed next); key a new one with [`Hmac::new`], or clone a keyed value
    /// first.
    #[must_use]
    pub fn finalize_wiping(&mut self) -> Digest {
        #[cfg(feature = "fips-mode")]
        crate::fips::assert(crate::fips::needs::HMAC);
        // a value keyed before the mode was entered did not pass the checks of `new`
        #[cfg(feature = "fips-mode")]
        crate::fips::forbid_unless(
            !self.short_key,
            "FIPS mode: an HMAC key is at least 112 bits",
        );
        #[cfg(feature = "fips-mode")]
        crate::fips::forbid_unless(
            H::MODULE_HASH.is_some(),
            "FIPS mode: HMAC needs an approved hash of this crate",
        );
        self.finalize_wiping_unchecked()
    }

    /// [`finalize`] without the gate of the FIPS mode: for that mode's own self-tests and checks.
    pub(crate) fn finalize_unchecked(mut self) -> Digest {
        self.finalize_wiping_unchecked()
    }

    /// [`finalize_wiping`] without the gate of the FIPS mode.
    pub(crate) fn finalize_wiping_unchecked(&mut self) -> Digest {
        let inner_digest = self.inner.finalize_reset();
        self.outer.update(inner_digest.as_bytes());
        self.outer.finalize_reset()
    }

    /// [`Hmac::new`] after the rules of `policy`: [`crate::policy::Alg::Hmac`] allowed, the hash in `mac_hashes` and the
    /// key at least `mac_min_key_len` octets. [`Hmac::new`] itself accepts any key, including none.
    ///
    /// # Errors
    ///
    /// [`crate::error::Error::Policy`] for a refusal.
    pub fn new_under_policy(
        key: &[u8],
        policy: &crate::policy::Policy,
    ) -> crate::error::Result<Self> {
        policy.check_alg(crate::policy::Alg::Hmac)?;
        policy.check_mac_hash_type::<H>()?;
        policy.check_mac_key(key.len())?;
        Ok(Self::new(key))
    }

    /// Finish and compare the **leftmost `expected.len()` octets** of the MAC with `expected` in constant time: a MAC
    /// truncated by the protocol (`IPsec`'s HMAC-SHA-256-128 and HMAC-SHA-1-96, SRTP's 32-bit tag, RFC 2104 section 5).
    /// An empty `expected`, or one longer than the MAC, is false. **There is no floor here beyond one octet**: a
    /// forger's chance per attempt is `2^-(8 * len)`, and a caller that takes the length from the peer must bound it
    /// itself or use [`Hmac::verify_truncated_under_policy`].
    #[must_use]
    pub fn verify_truncated(self, expected: &[u8]) -> bool {
        let mac = self.finalize();
        let n = expected.len();
        n != 0 && n <= mac.as_bytes().len() && ct::eq(&mac.as_bytes()[..n], expected)
    }

    /// [`Hmac::verify_truncated`] after the rules of `policy`: the tag at least `mac_min_tag_len` octets.
    ///
    /// # Errors
    ///
    /// [`crate::error::Error::Policy`] for a tag under the floor; otherwise `Ok` of the comparison.
    pub fn verify_truncated_under_policy(
        self,
        expected: &[u8],
        policy: &crate::policy::Policy,
    ) -> crate::error::Result<bool> {
        policy.check_alg(crate::policy::Alg::Hmac)?;
        policy.check_mac_tag(expected.len())?;
        Ok(self.verify_truncated(expected))
    }

    /// Finish and compare against `expected` in constant time. A wrong length is simply false.
    #[must_use]
    pub fn verify(mut self, expected: &[u8]) -> bool {
        ct::eq(self.finalize_wiping().as_bytes(), expected)
    }

    /// One-shot MAC.
    #[must_use]
    pub fn mac(key: &[u8], data: &[u8]) -> Digest {
        let mut h = Self::new(key);
        h.update(data);
        h.finalize_wiping()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(all(feature = "sha1", feature = "sha2"))]
    use crate::sha1::Sha1;
    #[cfg(all(feature = "sha1", feature = "sha2"))]
    use crate::sha2::{Sha256, Sha512};

    /// After `finalize_wiping` neither hash state holds anything derived from the key or the message: each finishes to
    /// the hash of the empty string, which a keyed state would not. A key longer than the block exercises the
    /// hash-then-pad branch too.
    #[cfg(all(feature = "sha1", feature = "sha2"))]
    fn spent<H: Hash>() {
        for key_len in [0usize, 7, H::BLOCK_LEN, H::BLOCK_LEN + 1, 3 * H::BLOCK_LEN] {
            let key = alloc::vec![0x42u8; key_len];
            let mut m = Hmac::<H>::new_unchecked(&key);
            m.update(b"a message that is long enough to leave a partial block behind");
            let by_value = {
                let mut c = m.clone();
                c.update(b"!");
                c.finalize_unchecked()
            };
            m.update(b"!");
            let tag = m.finalize_wiping_unchecked();
            assert_eq!(tag, by_value, "key of {key_len} octets");
            assert_eq!(
                m.inner.clone().finalize(),
                H::digest(b""),
                "inner, key of {key_len} octets"
            );
            assert_eq!(
                m.outer.clone().finalize(),
                H::digest(b""),
                "outer, key of {key_len} octets"
            );
        }
    }

    #[cfg(all(feature = "sha1", feature = "sha2"))]
    #[test]
    fn finalize_wiping_leaves_no_keyed_state() {
        spent::<Sha1>();
        spent::<Sha256>();
        spent::<Sha512>();
    }

    /// RFC 4231 test case 2 through the in-place and the by-value finishers.
    #[cfg(all(feature = "sha1", feature = "sha2"))]
    #[test]
    fn the_finishers_agree_on_a_known_tag() {
        let want: [u8; 32] = [
            0x5b, 0xdc, 0xc1, 0x46, 0xbf, 0x60, 0x75, 0x4e, 0x6a, 0x04, 0x24, 0x26, 0x08, 0x95,
            0x75, 0xc7, 0x5a, 0x00, 0x3f, 0x08, 0x9d, 0x27, 0x39, 0x83, 0x9d, 0xec, 0x58, 0xb9,
            0x64, 0xec, 0x38, 0x43,
        ];
        let mut m = Hmac::<Sha256>::new_unchecked(b"Jefe");
        m.update(b"what do ya want for nothing?");
        assert_eq!(m.clone().finalize_unchecked().as_bytes(), want);
        assert_eq!(m.finalize_wiping_unchecked().as_bytes(), want);
    }
}
