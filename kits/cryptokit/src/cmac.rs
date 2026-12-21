//! CMAC, the cipher-based message authentication code of NIST SP 800-38B, over any [`BlockCipher`]: AES (RFC 4493,
//! `AUTH_AES_CMAC_96` of RFC 4494, `PRF_AES128_CMAC` of RFC 4615, SP 800-108's CMAC KDF) and, with the `des` feature,
//! Triple DES.
//!
//! The message is whole octets (SP 800-38B allows any number of bits; no protocol here uses a fraction of an octet). The
//! tag is the full block, or its leftmost octets: [`Cmac::verify`] takes a tag of 1 to the block length octets.
//! SP 800-38B appendix A asks for care with short tags (a forger's chance per attempt is `2^-(8 * len)`) and says
//! how to choose; the length is the caller's, and a floor is a [`crate::policy::Policy`] (`mac_min_tag_len`) applied by
//! [`Cmac::verify_under_policy`].
//!
//! # Side channels
//!
//! The subkeys `K1` and `K2` and the intermediate `CIPH_K(0^b)` are secret (SP 800-38B section 5.3); they are held in
//! wiping guards. The doubling is a shift with a masked XOR of `R_b` (no branch on the top bit), the message is only ever
//! exclusive-ored and fed to the cipher, and the verification compares in constant time. The only branches are on lengths.
//!
//! <!-- example: cmac rfc4493 ex2 -->
//! # Example
//!
//! AES-CMAC with the key and the 16-octet message of RFC 4493 section 4 (example 2).
//!
//! ```
//! use cryptokit::aes::Aes;
//! use cryptokit::cmac::Cmac;
//! # fn hex(s: &str) -> Vec<u8> {
//! #     let digits: Vec<u8> = s.bytes().filter(u8::is_ascii_hexdigit).collect();
//! #     digits
//! #         .chunks(2)
//! #         .map(|p| u8::from_str_radix(core::str::from_utf8(p).unwrap(), 16).unwrap())
//! #         .collect()
//! # }
//!
//! let aes = Aes::new(&hex("2b7e151628aed2a6abf7158809cf4f3c")).unwrap();
//! let cmac = Cmac::new(&aes).unwrap();
//! assert_eq!(
//!     cmac.mac(&hex("6bc1bee22e409f96e93d7e117393172a")).to_vec(),
//!     hex("070a16b46b4d4144f79bdd9dd04a287c")
//! );
//! ```

use crate::blockcipher::{BlockCipher, Buf, xor_into};
use crate::ct;
use crate::error::Error;

/// `R_b` of SP 800-38B section 5.3 for a block of `block_len` octets: `0^120 || 10000111` for 128 bits and
/// `0^59 || 11011` for 64, as an octet (the rest is zero).
const fn rb(block_len: usize) -> u8 {
    if block_len == 16 { 0x87 } else { 0x1b }
}

/// `block << 1`, exclusive-ored with `R_b` when the bit shifted out was 1 (SP 800-38B section 6.1 steps 2 and 3), branch free.
fn double(block: &mut [u8]) {
    let msb = block[0] >> 7;
    let mut carry = 0u8;
    for b in block.iter_mut().rev() {
        let next = *b >> 7;
        *b = (*b << 1) | carry;
        carry = next;
    }
    let rb = rb(block.len());
    if let Some(last) = block.last_mut() {
        *last ^= rb & 0u8.wrapping_sub(msb);
    }
}

/// A CMAC key: the block cipher and the two subkeys derived from it (SP 800-38B section 6.1).
pub struct Cmac<C: BlockCipher> {
    cipher: C,
    k1: ct::Secret<Buf<C>>,
    k2: ct::Secret<Buf<C>>,
}

impl<C: BlockCipher> core::fmt::Debug for Cmac<C> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Cmac{ key: <redacted> }")
    }
}

impl<C: BlockCipher> Cmac<C> {
    /// Derives the subkeys from `cipher`.
    ///
    /// # Errors
    ///
    /// [`Error::Fips`] in the FIPS mode when the cipher is refused or the module is in the error state.
    pub fn new(cipher: C) -> Result<Self, Error> {
        #[cfg(feature = "fips-mode")]
        crate::fips::require(crate::fips::needs::CMAC)?;
        Self::new_unchecked(cipher)
    }

    /// [`Cmac::new`] without the gate of the FIPS mode, for that mode's own self-test.
    pub(crate) fn new_unchecked(cipher: C) -> Result<Self, Error> {
        cipher.mode_gate(false)?;
        let mut k1 = Buf::<C>::zero();
        // L = CIPH_K(0^b): kept in K1's guard, which then becomes K1 and is doubled once more for K2
        cipher.encrypt_block(&mut k1.block);
        double(k1.block.as_mut());
        let mut k2 = Buf::<C>::zero();
        k2.block = k1.block;
        double(k2.block.as_mut());
        Ok(Self { cipher, k1, k2 })
    }

    /// The tag length of a full CMAC: the block length of the cipher.
    #[must_use]
    pub const fn tag_len(&self) -> usize {
        C::BLOCK_LEN
    }

    /// Starts a computation that takes the message in pieces.
    #[must_use]
    pub fn stream(&self) -> CmacStream<'_, C> {
        CmacStream {
            mac: self,
            x: Buf::<C>::zero(),
            pending: Buf::<C>::zero(),
            len: 0,
        }
    }

    /// The CMAC of `data`.
    #[must_use]
    pub fn mac(&self, data: &[u8]) -> C::Block {
        self.mac_parts(&[data])
    }

    /// The CMAC of the concatenation of `parts`.
    #[must_use]
    pub fn mac_parts(&self, parts: &[&[u8]]) -> C::Block {
        let mut stream = self.stream();
        for part in parts {
            stream.update(part);
        }
        stream.finalize()
    }

    /// Checks that `tag`, 1 to [`Cmac::tag_len`] octets, is the leftmost octets of the CMAC of `data`, in constant time
    /// (SP 800-38B section 6.3).
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a tag that is empty or longer than a block, or that does not match (the same error, so that
    /// the cause is no oracle).
    pub fn verify(&self, data: &[u8], tag: &[u8]) -> Result<(), Error> {
        self.verify_parts(&[data], tag)
    }

    /// [`Cmac::verify`] after the rule of `policy` on the tag length: at least `mac_min_tag_len` octets. The choice of
    /// the algorithm and of the key length is made where the key is set, by [`new_aes_under_policy`].
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] for a refusal; otherwise as [`Cmac::verify`].
    pub fn verify_under_policy(
        &self,
        data: &[u8],
        tag: &[u8],
        policy: &crate::policy::Policy,
    ) -> Result<(), Error> {
        policy.check_mac_tag(tag.len())?;
        self.verify(data, tag)
    }

    /// [`Cmac::verify`] over the concatenation of `parts`.
    ///
    /// # Errors
    ///
    /// As [`Cmac::verify`].
    pub fn verify_parts(&self, parts: &[&[u8]], tag: &[u8]) -> Result<(), Error> {
        if tag.is_empty() || tag.len() > C::BLOCK_LEN {
            return Err(Error::Invalid("CMAC tag length"));
        }
        let full = ct::Secret::new(crate::blockcipher::Buf::<C> {
            block: self.mac_parts(parts),
        });
        if ct::eq(&full.block.as_ref()[..tag.len()], tag) {
            Ok(())
        } else {
            Err(Error::Invalid("CMAC tag does not match"))
        }
    }
}

/// A CMAC computation in progress ([`Cmac::stream`]).
pub struct CmacStream<'a, C: BlockCipher> {
    mac: &'a Cmac<C>,
    /// The chaining value `C_i`.
    x: ct::Secret<Buf<C>>,
    /// The last, not yet processed, block of the message so far (it is masked with a subkey only at the end).
    pending: ct::Secret<Buf<C>>,
    /// Octets in `pending`: `C::BLOCK_LEN` once a block is full.
    len: usize,
}

impl<C: BlockCipher> core::fmt::Debug for CmacStream<'_, C> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("CmacStream{ state: <redacted> }")
    }
}

impl<C: BlockCipher> CmacStream<'_, C> {
    /// Feeds more of the message.
    pub fn update(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            if self.len == C::BLOCK_LEN {
                // more data follows, so the full block is not the last: C_i = CIPH(C_{i-1} xor M_i)
                xor_into(self.x.block.as_mut(), self.pending.block.as_ref());
                self.mac.cipher.encrypt_block(&mut self.x.block);
                self.len = 0;
            }
            let take = (C::BLOCK_LEN - self.len).min(data.len());
            self.pending.block.as_mut()[self.len..self.len + take].copy_from_slice(&data[..take]);
            self.len += take;
            data = &data[take..];
        }
    }

    /// The tag of everything fed so far (SP 800-38B section 6.2 steps 3 to 7).
    #[must_use]
    pub fn finalize(mut self) -> C::Block {
        if self.len == C::BLOCK_LEN {
            // a complete last block is masked with K1
            xor_into(self.pending.block.as_mut(), self.mac.k1.block.as_ref());
        } else {
            // the padding string 10...0, then K2 (an empty message is one block of padding)
            let len = self.len;
            let block = self.pending.block.as_mut();
            block[len] = 0x80;
            block[len + 1..].fill(0);
            xor_into(block, self.mac.k2.block.as_ref());
        }
        xor_into(self.x.block.as_mut(), self.pending.block.as_ref());
        self.mac.cipher.encrypt_block(&mut self.x.block);
        self.x.block
    }
}

/// AES-CMAC-PRF-128 (RFC 4615 section 3): CMAC with a key of any length, 16 octets as they are and other lengths first
/// hashed to a key by `AES-CMAC(0^128, VK)`. Returns the 16-octet output. The inner key and the intermediate are wiped.
///
/// # Errors
///
/// As [`Cmac::new`].
pub fn aes_cmac_prf_128(key: &[u8], message: &[u8]) -> Result<[u8; 16], Error> {
    let derived;
    let k: &[u8] = if key.len() == 16 {
        key
    } else {
        let zero = crate::aes::Aes::new(&[0u8; 16])?;
        derived = ct::Secret::new(Cmac::new(&zero)?.mac(key));
        &*derived
    };
    let aes = crate::aes::Aes::new(k)?;
    Ok(Cmac::new(&aes)?.mac(message))
}

/// CMAC over AES after the rules of `policy`: AES-CMAC allowed and the key at least `aes_min_key_len` octets.
///
/// # Errors
///
/// [`Error::Policy`] for a refusal; otherwise as [`Cmac::new`].
pub fn new_aes_under_policy<'a>(
    aes: &'a crate::aes::Aes,
    policy: &crate::policy::Policy,
) -> Result<Cmac<&'a crate::aes::Aes>, Error> {
    policy.check_alg(crate::policy::Alg::AesCmac)?;
    policy.check_aes_key(aes.key_len())?;
    Cmac::new(aes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aes::Aes;

    /// A key holds two guards (`K1`, `K2`), a computation two more (the chaining value and the last block), and a
    /// verification a fifth (the full tag), each non-zero when it drops.
    #[test]
    fn the_subkeys_and_the_state_are_wiped() {
        let aes = Aes::new(&[1; 16]).unwrap();
        let before = ct::observe::nonzero_drops();
        let cmac = Cmac::new(&aes).unwrap();
        assert_eq!(
            ct::observe::nonzero_drops() - before,
            0,
            "the subkeys are kept"
        );
        let _ = cmac.mac(b"some message to authenticate");
        assert_eq!(
            ct::observe::nonzero_drops() - before,
            2,
            "chaining value and last block"
        );
        let tag = cmac.mac(b"x");
        cmac.verify(b"x", &tag).unwrap();
        assert_eq!(
            ct::observe::nonzero_drops() - before,
            2 + 2 + 3,
            "a MAC, and a verification (its MAC and the tag)"
        );
        drop(cmac);
        assert_eq!(
            ct::observe::nonzero_drops() - before,
            2 + 2 + 3 + 2,
            "K1 and K2"
        );
    }

    #[test]
    fn double_is_a_shift_with_the_reduction_constant_of_the_block_size() {
        let mut b = [0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        double(&mut b);
        assert_eq!(
            b,
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02 ^ 0x87]
        );
        let mut b = [0x80, 0, 0, 0, 0, 0, 0, 0];
        double(&mut b);
        assert_eq!(b, [0, 0, 0, 0, 0, 0, 0, 0x1b]);
        let mut b = [0x40, 0, 0, 0, 0, 0, 0, 0];
        double(&mut b);
        assert_eq!(b, [0x80, 0, 0, 0, 0, 0, 0, 0]);
    }
}
