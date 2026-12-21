//! CCM, counter with CBC-MAC (NIST SP 800-38C, RFC 3610), over any block cipher with 16-octet blocks: AES in TLS
//! (`TLS_AES_128_CCM_SHA256`, `TLS_AES_128_CCM_8_SHA256`, RFC 6655 and RFC 8446), ESP (RFC 4309), CMS, 802.11, and with
//! another 128-bit cipher whatever protocol names one.
//!
//! # Parameters accepted
//!
//! The formatting function of SP 800-38C appendix A and RFC 3610 section 2: a nonce of 7 to 13 octets (`15 - L`; `L`, the
//! width of the length field, is 2 to 8 and follows from the nonce), a tag of 4, 6, 8, 10, 12, 14 or 16 octets (`M`),
//! any additional data under `2^64` octets, and a message of fewer than `2^(8L)` octets. The tag length is the length of
//! the buffer given: SP 800-38C fixes it per key and RFC 3610 per use, so it is the caller's; a floor is a
//! [`crate::policy::Policy`] (`aead_min_tag_len`), applied by the `*_under_policy` functions. All 7 nonce lengths and all 7
//! tag lengths work, and so do the profiles of RFC 5116 (nonce 12, tag 16) and RFC 6655 (nonce 12, tag 16 or 8) through
//! [`AeadCcm`].
//!
//! One departure from the wording of SP 800-38C section 6.2 step 1, which returns INVALID when the ciphertext is no longer
//! than the tag: an empty message is allowed, because RFC 3610 allows it ("0 <= l(m)") and Wycheproof has cases for it.
//!
//! # Opening
//!
//! The MAC is over the plaintext, so decryption comes first. [`Ccm::open_detached`] decrypts in place, recomputes the MAC,
//! compares it in constant time and, on a mismatch, applies the same keystream once more, which restores the
//! ciphertext exactly: a failed open leaves the buffer as it was and reports one error whatever the cause (RFC 3610
//! section 2.5, SP 800-38C section 6.2). The plaintext of a forgery is in the caller's buffer only for the time of the
//! call.
//!
//! # Side channels
//!
//! Nothing branches on key, nonce or data octets: lengths are public, the CBC-MAC and the counter blocks are the cipher
//! applied to XORs, and the tag check is [`crate::ct::eq`]. The CBC-MAC state, the keystream block `S_0` and the
//! counter-mode stream are held in wiping guards.
//!
//! <!-- example: ccm sp800-38c c1 -->
//! # Example
//!
//! AES-CCM with the first example of SP 800-38C appendix C.1: a 56-bit nonce, 8 octets of additional data, a 4-octet payload
//! and a 4-octet tag. Any nonce of 7 to 13 octets and any even tag length from 4 to 16 octets is accepted.
//!
//! ```
//! use cryptokit::ccm::Ccm;
//! # fn hex(s: &str) -> Vec<u8> {
//! #     let digits: Vec<u8> = s.bytes().filter(u8::is_ascii_hexdigit).collect();
//! #     digits
//! #         .chunks(2)
//! #         .map(|p| u8::from_str_radix(core::str::from_utf8(p).unwrap(), 16).unwrap())
//! #         .collect()
//! # }
//!
//! let ccm = Ccm::from_aes_key(&hex("404142434445464748494a4b4c4d4e4f")).unwrap();
//! let nonce = hex("10111213141516");
//! let aad = hex("0001020304050607");
//! let mut data = hex("20212223");
//! let mut tag = [0u8; 4];
//! ccm.seal_detached(&nonce, &aad, &mut data, &mut tag).unwrap();
//! assert_eq!(data, hex("7162015b"));
//! assert_eq!(tag.to_vec(), hex("4dac255d"));
//!
//! ccm.open_detached(&nonce, &aad, &mut data, &tag).unwrap();
//! assert_eq!(data, hex("20212223"));
//! ```

#![allow(
    clippy::cast_possible_truncation,
    reason = "every narrowing cast is of a value the encoding bounds: `L` is 2 to 8, `M` 4 to 16, and an additional-data length is cast only in the branch whose range fits"
)]

use crate::aead::Aead;
use crate::blockcipher::{BlockCipher, Buf, xor_into};
use crate::ct;
use crate::ctr::Ctr;
use crate::error::Error;

/// The shortest tag in octets SP 800-38C section 5.4 allows ("no value of Tlen smaller than 32 shall be valid").
pub const MIN_TAG_LEN: usize = 4;
/// The longest tag, a whole block.
pub const MAX_TAG_LEN: usize = 16;
/// The shortest nonce, `L = 8` (SP 800-38C appendix A.1: `n` from 7 to 13).
pub const MIN_NONCE_LEN: usize = 7;
/// The longest nonce, `L = 2`.
pub const MAX_NONCE_LEN: usize = 13;

/// The 16-octet block `B_0`, or a counter block `A_i` for `i`: the flags octet, the nonce and an `L`-octet number. Not
/// secret (nonce and public lengths), but built in a wiped guard anyway because the counter blocks go to the cipher.
fn format_block(flags: u8, nonce: &[u8], number: u64, l: usize) -> [u8; 16] {
    let mut block = [0u8; 16];
    block[0] = flags;
    block[1..=nonce.len()].copy_from_slice(nonce);
    let bytes = number.to_be_bytes();
    let take = l.min(8);
    block[16 - take..].copy_from_slice(&bytes[8 - take..]);
    block
}

/// The CBC-MAC of RFC 3610 section 2.2 over `B_0`, the encoded additional data, and the message.
struct CbcMac<'a, C: BlockCipher<Block = [u8; 16]>> {
    cipher: &'a C,
    x: ct::Secret<Buf<C>>,
    pending: ct::Secret<Buf<C>>,
    len: usize,
}

impl<'a, C: BlockCipher<Block = [u8; 16]>> CbcMac<'a, C> {
    /// Starts with `X_1 = E(K, B_0)`.
    fn new(cipher: &'a C, b0: &[u8; 16]) -> Self {
        let mut x = Buf::<C>::zero();
        x.block = *b0;
        cipher.encrypt_block(&mut x.block);
        Self {
            cipher,
            x,
            pending: Buf::<C>::zero(),
            len: 0,
        }
    }

    fn feed(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            let take = (16 - self.len).min(data.len());
            self.pending.block[self.len..self.len + take].copy_from_slice(&data[..take]);
            self.len += take;
            data = &data[take..];
            if self.len == 16 {
                self.flush();
            }
        }
    }

    /// Pads the block in progress with zeros and processes it (the end of the additional data, and of the message).
    fn flush(&mut self) {
        if self.len > 0 {
            self.pending.block[self.len..].fill(0);
            xor_into(self.x.block.as_mut(), self.pending.block.as_ref());
            self.cipher.encrypt_block(&mut self.x.block);
            self.len = 0;
        }
    }

    /// `T`, before it is truncated and masked.
    fn finish(mut self) -> ct::Secret<Buf<C>> {
        self.flush();
        let mut t = Buf::<C>::zero();
        t.block = self.x.block;
        t
    }
}

/// CCM with a block cipher of 16-octet blocks; the nonce, the tag and the associated data are the caller's per call.
pub struct Ccm<C: BlockCipher<Block = [u8; 16]>> {
    cipher: C,
}

impl<C: BlockCipher<Block = [u8; 16]>> core::fmt::Debug for Ccm<C> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Ccm{ key: <redacted> }")
    }
}

impl<C: BlockCipher<Block = [u8; 16]>> Ccm<C> {
    /// CCM over `cipher`, which holds the key.
    #[must_use]
    pub const fn new(cipher: C) -> Self {
        Self { cipher }
    }

    /// The parameters of a call, or why they are not valid (SP 800-38C appendix A.1, RFC 3610 section 2.1): `L` for this
    /// nonce.
    fn check(nonce: &[u8], data_len: usize, tag_len: usize) -> Result<usize, Error> {
        if !(MIN_NONCE_LEN..=MAX_NONCE_LEN).contains(&nonce.len()) {
            return Err(Error::Invalid("CCM nonce length"));
        }
        if !(MIN_TAG_LEN..=MAX_TAG_LEN).contains(&tag_len) || tag_len % 2 != 0 {
            return Err(Error::Invalid("CCM tag length"));
        }
        let l = 15 - nonce.len();
        if l < 8 && (data_len as u64) >> (8 * l) != 0 {
            return Err(Error::TooLong("CCM message does not fit the length field"));
        }
        Ok(l)
    }

    /// `T` over the nonce, additional data and `data` (the plaintext).
    fn cbc_mac(
        &self,
        nonce: &[u8],
        aad: &[u8],
        data: &[u8],
        tag_len: usize,
        l: usize,
    ) -> ct::Secret<Buf<C>> {
        let flags =
            (u8::from(!aad.is_empty()) << 6) | ((((tag_len - 2) / 2) as u8) << 3) | (l - 1) as u8;
        let b0 = format_block(flags, nonce, data.len() as u64, l);
        let mut mac = CbcMac::new(&self.cipher, &b0);
        if !aad.is_empty() {
            let mut encoded = [0u8; 10];
            let n = if aad.len() < 0xff00 {
                encoded[..2].copy_from_slice(&(aad.len() as u16).to_be_bytes());
                2
            } else if (aad.len() as u64) < 1 << 32 {
                encoded[..2].copy_from_slice(&[0xff, 0xfe]);
                encoded[2..6].copy_from_slice(&(aad.len() as u32).to_be_bytes());
                6
            } else {
                encoded[..2].copy_from_slice(&[0xff, 0xff]);
                encoded[2..].copy_from_slice(&(aad.len() as u64).to_be_bytes());
                10
            };
            mac.feed(&encoded[..n]);
            mac.feed(aad);
            mac.flush();
        }
        mac.feed(data);
        mac.finish()
    }

    /// The keystream block `S_0` that masks the tag (counter 0), in a guard.
    fn s0(&self, nonce: &[u8], l: usize) -> ct::Secret<Buf<C>> {
        let mut s0 = Buf::<C>::zero();
        s0.block = format_block((l - 1) as u8, nonce, 0, l);
        self.cipher.encrypt_block(&mut s0.block);
        s0
    }

    /// Counter mode over `data` from counter 1 (SP 800-38C appendix A.3).
    fn crypt(&self, nonce: &[u8], l: usize, data: &mut [u8]) -> Result<(), Error> {
        let start = format_block((l - 1) as u8, nonce, 1, l);
        Ctr::new(&self.cipher, &start, (8 * l) as u32)?.apply(data)
    }

    /// Encrypts `data` in place and writes the tag, `tag.len()` octets, to `tag` (SP 800-38C section 6.1).
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a nonce not of 7 to 13 octets or a tag length not in 4, 6, ..., 16; [`Error::TooLong`] when
    /// `data` does not fit the length field of the nonce; [`Error::Fips`] in the FIPS mode when the self-test fails. On
    /// error `data` is unchanged.
    pub fn seal_detached(
        &self,
        nonce: &[u8],
        aad: &[u8],
        data: &mut [u8],
        tag: &mut [u8],
    ) -> Result<(), Error> {
        #[cfg(feature = "fips-mode")]
        crate::fips::require(crate::fips::needs::CCM_ENCRYPT)?;
        self.seal_unchecked(nonce, aad, data, tag)
    }

    /// [`Ccm::seal_detached`] without the gate of the FIPS mode, for that mode's own self-test.
    pub(crate) fn seal_unchecked(
        &self,
        nonce: &[u8],
        aad: &[u8],
        data: &mut [u8],
        tag: &mut [u8],
    ) -> Result<(), Error> {
        self.cipher.mode_gate(false)?;
        let l = Self::check(nonce, data.len(), tag.len())?;
        let t = self.cbc_mac(nonce, aad, data, tag.len(), l);
        self.crypt(nonce, l, data)?;
        let s0 = self.s0(nonce, l);
        for ((out, t), s) in tag.iter_mut().zip(t.block.as_ref()).zip(s0.block.as_ref()) {
            *out = t ^ s;
        }
        Ok(())
    }

    /// Decrypts `data` in place if `tag` is correct (SP 800-38C section 6.2; RFC 3610 section 2.5).
    ///
    /// # Errors
    ///
    /// As [`Ccm::seal_detached`], and [`Error::Invalid`] for a tag that does not verify, in which case `data` is the
    /// ciphertext it was.
    pub fn open_detached(
        &self,
        nonce: &[u8],
        aad: &[u8],
        data: &mut [u8],
        tag: &[u8],
    ) -> Result<(), Error> {
        #[cfg(feature = "fips-mode")]
        crate::fips::require(crate::fips::needs::CCM_DECRYPT)?;
        self.open_unchecked(nonce, aad, data, tag)
    }

    /// [`Ccm::open_detached`] without the gate of the FIPS mode, for that mode's own self-test.
    pub(crate) fn open_unchecked(
        &self,
        nonce: &[u8],
        aad: &[u8],
        data: &mut [u8],
        tag: &[u8],
    ) -> Result<(), Error> {
        self.cipher.mode_gate(false)?;
        let l = Self::check(nonce, data.len(), tag.len())?;
        self.crypt(nonce, l, data)?;
        let t = self.cbc_mac(nonce, aad, data, tag.len(), l);
        let s0 = self.s0(nonce, l);
        let mut expected = ct::Secret::new([0u8; 16]);
        xor_into(&mut *expected, t.block.as_ref());
        xor_into(&mut *expected, s0.block.as_ref());
        if ct::eq(&expected[..tag.len()], tag) {
            Ok(())
        } else {
            // counter mode is its own inverse: the ciphertext comes back and no plaintext is released
            self.crypt(nonce, l, data)?;
            Err(Error::Invalid("authentication failed"))
        }
    }
}

#[cfg(feature = "aes")]
impl Ccm<crate::aes::Aes> {
    /// AES-CCM from a key of 16, 24 or 32 octets.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for any other key length.
    pub fn from_aes_key(key: &[u8]) -> Result<Self, Error> {
        Ok(Self::new(crate::aes::Aes::new(key)?))
    }

    /// [`Ccm::seal_detached`] after the rules of `policy`: AES-CCM allowed, the key length at least `aes_min_key_len`
    /// and the tag at least `aead_min_tag_len`.
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] for a refusal; otherwise as [`Ccm::seal_detached`].
    pub fn seal_detached_under_policy(
        &self,
        nonce: &[u8],
        aad: &[u8],
        data: &mut [u8],
        tag: &mut [u8],
        policy: &crate::policy::Policy,
    ) -> Result<(), Error> {
        self.check_policy(tag.len(), policy)?;
        self.seal_detached(nonce, aad, data, tag)
    }

    /// [`Ccm::open_detached`] after the rules of `policy`; see [`Ccm::seal_detached_under_policy`].
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] for a refusal; otherwise as [`Ccm::open_detached`].
    pub fn open_detached_under_policy(
        &self,
        nonce: &[u8],
        aad: &[u8],
        data: &mut [u8],
        tag: &[u8],
        policy: &crate::policy::Policy,
    ) -> Result<(), Error> {
        self.check_policy(tag.len(), policy)?;
        self.open_detached(nonce, aad, data, tag)
    }

    fn check_policy(&self, tag_len: usize, policy: &crate::policy::Policy) -> Result<(), Error> {
        policy.check_alg(crate::policy::Alg::AesCcm)?;
        policy.check_aes_key(self.cipher.key_len())?;
        policy.check_aead_tag(tag_len)
    }
}

/// AES-CCM with a nonce of `N` octets and a tag of `T` octets fixed in the type, as the [`Aead`] interface wants:
/// [`AesCcm`] is `AEAD_AES_128_CCM` and `AEAD_AES_256_CCM` of RFC 5116 sections 5.3 and 5.4 and `TLS_AES_*_CCM_SHA256`
/// (nonce 12, tag 16) and [`AesCcm8`] the `_CCM_8` of RFC 6655 (tag 8). The key length (16, 24 or 32) is the key's.
pub struct AeadCcm<const N: usize, const T: usize>(Ccm<crate::aes::Aes>);

/// AES-CCM with a 12-octet nonce and a 16-octet tag (RFC 5116 section 5.3, RFC 6655 section 3).
pub type AesCcm = AeadCcm<12, 16>;
/// AES-CCM with a 12-octet nonce and an 8-octet tag (the `_CCM_8` of RFC 6655).
pub type AesCcm8 = AeadCcm<12, 8>;

impl<const N: usize, const T: usize> core::fmt::Debug for AeadCcm<N, T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("AeadCcm{ key: <redacted> }")
    }
}

impl<const N: usize, const T: usize> AeadCcm<N, T> {
    /// Builds the AEAD from an AES key of 16, 24 or 32 octets.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for any other key length, or when `N` and `T` are not a nonce and tag length CCM has.
    pub fn new(key: &[u8]) -> Result<Self, Error> {
        if !(MIN_NONCE_LEN..=MAX_NONCE_LEN).contains(&N)
            || !(MIN_TAG_LEN..=MAX_TAG_LEN).contains(&T)
            || T % 2 != 0
        {
            return Err(Error::Invalid("CCM parameters"));
        }
        Ccm::from_aes_key(key).map(Self)
    }
}

impl<const N: usize, const T: usize> Aead for AeadCcm<N, T> {
    fn key_len(&self) -> usize {
        self.0.cipher.key_len()
    }
    fn nonce_len(&self) -> usize {
        N
    }
    fn tag_len(&self) -> usize {
        T
    }
    fn seal_detached(
        &self,
        nonce: &[u8],
        aad: &[u8],
        data: &mut [u8],
        tag: &mut [u8],
    ) -> Result<(), Error> {
        if nonce.len() != N || tag.len() != T {
            return Err(Error::Invalid("CCM nonce or tag length"));
        }
        self.0.seal_detached(nonce, aad, data, tag)
    }
    fn open_detached(
        &self,
        nonce: &[u8],
        aad: &[u8],
        data: &mut [u8],
        tag: &[u8],
    ) -> Result<(), Error> {
        if nonce.len() != N || tag.len() != T {
            return Err(Error::Invalid("CCM nonce or tag length"));
        }
        self.0.open_detached(nonce, aad, data, tag)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aes::Aes;

    /// Sealing keeps the CBC-MAC state, the tag block `T`, the keystream block `S_0` and the counter-mode batch in wiping
    /// guards (and the CBC-MAC's last block); opening the same and the expected tag.
    #[test]
    fn the_mac_state_and_the_keystream_are_wiped() {
        let ccm = Ccm::new(Aes::new(&[1; 16]).unwrap());
        let (nonce, mut data, mut tag) = ([3u8; 12], *b"seventeen octets!", [0u8; 8]);
        let before = ct::observe::nonzero_drops();
        ccm.seal_detached(&nonce, b"aad", &mut data, &mut tag)
            .unwrap();
        // x and pending of the CBC-MAC, T, the counter-mode batch and its tail (17 octets end inside a block), S_0
        assert_eq!(ct::observe::nonzero_drops() - before, 6);
        let before = ct::observe::nonzero_drops();
        ccm.open_detached(&nonce, b"aad", &mut data, &tag).unwrap();
        // the same, and the expected tag
        assert_eq!(ct::observe::nonzero_drops() - before, 7);
    }

    #[test]
    fn the_formatting_of_b0_and_a_counter_block() {
        // SP 800-38C appendix C.1: B_0 = 4f 10 11 12 13 14 15 16 00..00 04, Ctr_0 = 07 10 11 .. 16 00..00
        let nonce = [0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16];
        let b0 = format_block(0x4f, &nonce, 4, 8);
        assert_eq!(
            b0,
            [
                0x4f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0, 0, 0, 0, 0, 0, 0, 4
            ]
        );
        assert_eq!(
            format_block(7, &nonce, 0, 8)[..9],
            [7, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0]
        );
    }
}
