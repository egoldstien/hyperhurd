//! AES-XCBC-MAC-96 (RFC 3566) and AES-XCBC-PRF-128 (RFC 4434): the XCBC variant of CBC-MAC with three keys derived from
//! one 128-bit key, as `IKE` (`AUTH_AES_XCBC_96`, `PRF_AES128_XCBC`) and `IPsec` ESP and AH use it.
//!
//! The full 128-bit value is [`Xcbc::mac`]; AES-XCBC-MAC-96 is its leftmost 96 bits ([`Xcbc::mac96`], and [`Xcbc::verify`]
//! compares in constant time any prefix of 1 to 16 octets: RFC 3566 section 4.3 says the whole value is computed and the
//! first 96 bits compared). AES-XCBC-PRF-128 is the same function without the truncation and with a key of any length
//! ([`prf128`]): a key of 128 bits is used as it is, a shorter one is padded on the right with zero bits, a longer one
//! is first replaced by the PRF of the all-zero key over it (RFC 4434 section 2).
//!
//! # Side channels
//!
//! The derived keys `K1` (an AES key schedule, wiped when dropped), `K2` and `K3` and the chaining value are secret and
//! held in wiping guards. The message is only exclusive-ored and fed to the cipher; the only branches are on lengths
//! (whether the last block is whole is public). The verification is constant time.

use crate::aes::Aes;
use crate::ct;
use crate::error::Error;

/// The key of AES-XCBC-MAC-96, in octets.
pub const KEY_LEN: usize = 16;

/// An AES-XCBC-MAC key: the three keys derived from the 128-bit key `K` (RFC 3566 section 4, step 1).
pub struct Xcbc {
    k1: Aes,
    k2: ct::Secret<[u8; 16]>,
    k3: ct::Secret<[u8; 16]>,
}

impl core::fmt::Debug for Xcbc {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Xcbc{ key: <redacted> }")
    }
}

impl Xcbc {
    /// Derives `K1`, `K2` and `K3` from `key`, which is exactly 16 octets (RFC 3566 section 4.1).
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] unless `key` is 16 octets; [`Error::Fips`] in the FIPS mode, which does not approve it.
    pub fn new(key: &[u8]) -> Result<Self, Error> {
        #[cfg(feature = "fips-mode")]
        crate::fips::restrict(
            false,
            "FIPS mode: AES-XCBC-MAC is not approved (no self-test, not in SP 800-38)",
        )?;
        if key.len() != KEY_LEN {
            return Err(Error::Invalid("AES-XCBC key must be 16 octets"));
        }
        let aes = Aes::new(key)?;
        let mut k = [
            ct::Secret::new([1u8; 16]),
            ct::Secret::new([2u8; 16]),
            ct::Secret::new([3u8; 16]),
        ];
        for block in &mut k {
            aes.encrypt_block(block);
        }
        let [k1, k2, k3] = k;
        // K1 is the key of the cipher that does the work; K2 and K3 are the masks of the last block
        let k1 = Aes::new(&*k1)?;
        Ok(Self { k1, k2, k3 })
    }

    /// The 128-bit AES-XCBC-MAC of `data`.
    #[must_use]
    pub fn mac(&self, data: &[u8]) -> [u8; 16] {
        self.mac_parts(&[data])
    }

    /// The 128-bit AES-XCBC-MAC of the concatenation of `parts`.
    #[must_use]
    pub fn mac_parts(&self, parts: &[&[u8]]) -> [u8; 16] {
        let mut stream = self.stream();
        for part in parts {
            stream.update(part);
        }
        stream.finalize()
    }

    /// AES-XCBC-MAC-96: the leftmost 96 bits of [`Xcbc::mac`] (RFC 3566 section 4, step 5).
    #[must_use]
    pub fn mac96(&self, data: &[u8]) -> [u8; 12] {
        let full = ct::Secret::new(self.mac(data));
        let mut out = [0u8; 12];
        out.copy_from_slice(&full[..12]);
        out
    }

    /// Starts a computation that takes the message in pieces.
    #[must_use]
    pub fn stream(&self) -> XcbcStream<'_> {
        XcbcStream {
            mac: self,
            e: ct::Secret::new([0u8; 16]),
            pending: ct::Secret::new([0u8; 16]),
            len: 0,
        }
    }

    /// Checks that `tag`, 1 to 16 octets, is the leftmost octets of the AES-XCBC-MAC of `data`, in constant time (12
    /// octets for AES-XCBC-MAC-96).
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a tag that is empty, longer than 16 octets or does not match (the same error).
    pub fn verify(&self, data: &[u8], tag: &[u8]) -> Result<(), Error> {
        if tag.is_empty() || tag.len() > 16 {
            return Err(Error::Invalid("AES-XCBC tag length"));
        }
        let full = ct::Secret::new(self.mac(data));
        if ct::eq(&full[..tag.len()], tag) {
            Ok(())
        } else {
            Err(Error::Invalid("AES-XCBC tag does not match"))
        }
    }

    /// [`Xcbc::verify`] after the rules of `policy`: AES-XCBC allowed and the tag at least `mac_min_tag_len` octets.
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] for a refusal; otherwise as [`Xcbc::verify`].
    pub fn verify_under_policy(
        &self,
        data: &[u8],
        tag: &[u8],
        policy: &crate::policy::Policy,
    ) -> Result<(), Error> {
        policy.check_alg(crate::policy::Alg::AesXcbc)?;
        policy.check_mac_tag(tag.len())?;
        self.verify(data, tag)
    }
}

/// An AES-XCBC computation in progress ([`Xcbc::stream`]).
pub struct XcbcStream<'a> {
    mac: &'a Xcbc,
    /// The chaining value `E[i-1]`.
    e: ct::Secret<[u8; 16]>,
    /// The last, not yet processed, block of the message so far.
    pending: ct::Secret<[u8; 16]>,
    /// Octets in `pending`: 16 once a block is full.
    len: usize,
}

impl core::fmt::Debug for XcbcStream<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("XcbcStream{ state: <redacted> }")
    }
}

impl XcbcStream<'_> {
    /// Feeds more of the message.
    pub fn update(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            if self.len == 16 {
                // more data follows, so the full block is not the last: E[i] = K1(M[i] xor E[i-1])
                for (e, m) in self.e.iter_mut().zip(self.pending.iter()) {
                    *e ^= m;
                }
                self.mac.k1.encrypt_block(&mut self.e);
                self.len = 0;
            }
            let take = (16 - self.len).min(data.len());
            self.pending[self.len..self.len + take].copy_from_slice(&data[..take]);
            self.len += take;
            data = &data[take..];
        }
    }

    /// The 128-bit value for everything fed so far (RFC 3566 section 4, step 4).
    #[must_use]
    pub fn finalize(mut self) -> [u8; 16] {
        // a whole last block is masked with K2; a short or empty one is padded with 10* and masked with K3
        let whole = self.len == 16;
        if !whole {
            let len = self.len;
            self.pending[len] = 0x80;
            self.pending[len + 1..].fill(0);
        }
        let mask = if whole { &self.mac.k2 } else { &self.mac.k3 };
        for ((e, m), k) in self.e.iter_mut().zip(self.pending.iter()).zip(mask.iter()) {
            *e ^= m ^ k;
        }
        self.mac.k1.encrypt_block(&mut self.e);
        *self.e
    }
}

/// AES-XCBC-PRF-128 (RFC 4434 section 2): AES-XCBC-MAC with a key of any length and no truncation. Returns the 16-octet
/// output. The adjusted key and the intermediate are wiped.
///
/// # Errors
///
/// As [`Xcbc::new`].
pub fn prf128(key: &[u8], message: &[u8]) -> Result<[u8; 16], Error> {
    let mut adjusted = ct::Secret::new([0u8; 16]);
    match key.len().cmp(&16) {
        core::cmp::Ordering::Less => adjusted[..key.len()].copy_from_slice(key),
        core::cmp::Ordering::Equal => adjusted.copy_from_slice(key),
        core::cmp::Ordering::Greater => {
            let zero = Xcbc::new(&[0u8; 16])?;
            *adjusted = zero.mac(key);
        }
    }
    Ok(Xcbc::new(&*adjusted)?.mac(message))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A key holds one guard per mask (`K2`, `K3`); a computation two more (the chaining value and the last block); a
    /// 96-bit tag one more (the full value).
    #[test]
    fn the_masks_and_the_state_are_wiped() {
        let before = ct::observe::nonzero_drops();
        let x = Xcbc::new(&[7u8; 16]).unwrap();
        let derived = ct::observe::nonzero_drops() - before;
        let _ = x.mac(b"message");
        assert_eq!(ct::observe::nonzero_drops() - before - derived, 2);
        let _ = x.mac96(b"x");
        assert_eq!(ct::observe::nonzero_drops() - before - derived, 2 + 3);
        drop(x);
        assert_eq!(ct::observe::nonzero_drops() - before - derived, 2 + 3 + 2);
    }
}
