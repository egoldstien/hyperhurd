//! `HChaCha20`, `XChaCha20` and `XChaCha20-Poly1305`: the extended-nonce `ChaCha` of `draft-irtf-cfrg-xchacha`.
//!
//! `XChaCha20` takes a 192-bit nonce. The first 128 bits go, with the key, through [`hchacha20`] to give a 256-bit subkey;
//! the subkey and the remaining 64 bits (after four zero octets) are then a `ChaCha20` key and 96-bit nonce, so a nonce
//! can be drawn at random under one key. [`XChaCha20Poly1305`] is the AEAD of RFC 8439 section 2.8 over that subkey and
//! nonce, and is built on [`crate::chacha`] unchanged. A deployment's refusal is `Alg::XChaCha20Poly1305` of
//! [`crate::policy`].
//!
//! **Evidence.** The draft itself is *not* among the served documents (`draft_list` of the `primarysource` server holds no
//! `draft-irtf-cfrg-xchacha`), so the construction here is written from the description above and is held to an
//! **oracle**, not to a published vector: `tests/data/xchacha_oracle.tsv` (made by `tests/data/new_algos_oracle.py`) derives
//! `HChaCha20` from the *pre-addition* state of OpenSSL's `ChaCha20` (the output of `HChaCha20` is words 0 to 3 and 12 to 15
//! of the state after the 20 rounds, before the feed-forward addition, which OpenSSL's keystream minus the initial state
//! gives), and `XChaCha20-Poly1305` as OpenSSL's `ChaCha20-Poly1305` under that subkey. The unit tests also check the draft's
//! `HChaCha20` and AEAD examples **as the author recalled them** (marked in the tests): those agree with the oracle, and
//! they are not a citation until the draft is imported.
//!
//! # Side channels and the FIPS mode
//!
//! As [`crate::chacha`]: add, rotate and XOR only. `ChaCha20` and Poly1305 are not approved, so in the `fips-mode`
//! feature every entry point is refused as the `chacha` module's are.

use crate::chacha::{self, ChaCha20Poly1305};
use crate::ct::{self, Secret};
use crate::{aead::Aead, error::Error};

/// The key length of `XChaCha20` and of the AEAD.
pub const KEY_LEN: usize = 32;
/// The nonce length: 192 bits.
pub const NONCE_LEN: usize = 24;
/// The tag length of `XChaCha20-Poly1305`.
pub const TAG_LEN: usize = 16;
/// The nonce length of [`hchacha20`]: 128 bits.
pub const HCHACHA_NONCE_LEN: usize = 16;

const NOT_APPROVED: &str = "FIPS mode: XChaCha20 and Poly1305 are not approved";

/// `HChaCha20`: the `ChaCha20` rounds over the state built from `key` and the 128-bit `nonce` (in the position of the block
/// counter and nonce), without the final addition; the output is state words 0 to 3 and 12 to 15, little-endian.
///
/// The result is a key: it is returned in a wiping guard-free array that the caller must wipe, so prefer the AEAD.
#[must_use]
pub fn hchacha20(key: &[u8; 32], nonce: &[u8; 16]) -> [u8; 32] {
    #[cfg(feature = "fips-mode")]
    crate::fips::forbid(NOT_APPROVED);
    let le = |b: &[u8]| u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
    let mut s = Secret::new([0u32; 16]);
    s[0] = 0x6170_7865;
    s[1] = 0x3320_646e;
    s[2] = 0x7962_2d32;
    s[3] = 0x6b20_6574;
    for i in 0..8 {
        s[4 + i] = le(&key[4 * i..]);
    }
    for i in 0..4 {
        s[12 + i] = le(&nonce[4 * i..]);
    }
    for _ in 0..10 {
        chacha::quarter_round(&mut s, 0, 4, 8, 12);
        chacha::quarter_round(&mut s, 1, 5, 9, 13);
        chacha::quarter_round(&mut s, 2, 6, 10, 14);
        chacha::quarter_round(&mut s, 3, 7, 11, 15);
        chacha::quarter_round(&mut s, 0, 5, 10, 15);
        chacha::quarter_round(&mut s, 1, 6, 11, 12);
        chacha::quarter_round(&mut s, 2, 7, 8, 13);
        chacha::quarter_round(&mut s, 3, 4, 9, 14);
    }
    let mut out = [0u8; 32];
    for (i, w) in [0usize, 1, 2, 3, 12, 13, 14, 15].into_iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&s[w].to_le_bytes());
    }
    out
}

/// The subkey and the 96-bit nonce `XChaCha20` runs `ChaCha20` with, for a 192-bit nonce.
fn derive(key: &[u8; 32], nonce: &[u8; 24]) -> (Secret<[u8; 32]>, [u8; 12]) {
    let mut h = [0u8; 16];
    h.copy_from_slice(&nonce[..16]);
    let mut sub = Secret::new([0u8; 32]);
    let mut raw = hchacha20(key, &h);
    sub.copy_from_slice(&raw);
    ct::zeroize(&mut raw);
    let mut n = [0u8; 12];
    n[4..].copy_from_slice(&nonce[16..]);
    (sub, n)
}

/// XORs the `XChaCha20` keystream starting at block `counter` into `buf` (encryption and decryption are the same
/// operation). The draft starts the AEAD at counter 1 and a bare stream at the caller's choice.
///
/// # Errors
///
/// [`Error::TooLong`] if the keystream would need a block counter beyond `2^32 - 1`; `buf` is then unchanged.
pub fn xchacha20_xor(
    key: &[u8; 32],
    counter: u32,
    nonce: &[u8; 24],
    buf: &mut [u8],
) -> Result<(), Error> {
    #[cfg(feature = "fips-mode")]
    crate::fips::restrict(false, NOT_APPROVED)?;
    let (sub, n) = derive(key, nonce);
    chacha::chacha20_xor(&sub, counter, &n, buf)
}

/// `XChaCha20-Poly1305`: `AEAD_XCHACHA20_POLY1305`, a 24-octet nonce and a 16-octet tag.
pub struct XChaCha20Poly1305 {
    key: Secret<[u8; 32]>,
}

impl core::fmt::Debug for XChaCha20Poly1305 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("XChaCha20Poly1305{ key: <redacted> }")
    }
}

impl XChaCha20Poly1305 {
    /// The key length in bytes.
    pub const KEY_LEN: usize = KEY_LEN;

    /// Builds the AEAD from a 32-octet key.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] unless `key` is 32 octets; [`Error::Fips`] in the FIPS mode.
    pub fn new(key: &[u8]) -> Result<Self, Error> {
        #[cfg(feature = "fips-mode")]
        crate::fips::restrict(false, NOT_APPROVED)?;
        let key: &[u8; 32] = key
            .try_into()
            .map_err(|_| Error::Invalid("XChaCha20-Poly1305 key length"))?;
        let mut k = Secret::new([0u8; 32]);
        k.copy_from_slice(key);
        Ok(Self { key: k })
    }

    /// [`XChaCha20Poly1305::new`] after the rules of `policy`: the algorithm must be allowed (`Alg::XChaCha20Poly1305`).
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] for a refusal; otherwise as [`XChaCha20Poly1305::new`].
    pub fn new_under_policy(key: &[u8], policy: &crate::policy::Policy) -> Result<Self, Error> {
        policy.check_alg(crate::policy::Alg::XChaCha20Poly1305)?;
        Self::new(key)
    }

    /// The inner `ChaCha20-Poly1305` under the subkey of `nonce`, and the 12-octet nonce it takes.
    fn inner(&self, nonce: &[u8], tag_len: usize) -> Result<(ChaCha20Poly1305, [u8; 12]), Error> {
        let nonce: &[u8; 24] = nonce
            .try_into()
            .map_err(|_| Error::Invalid("XChaCha20-Poly1305 nonce must be 24 bytes"))?;
        if tag_len != TAG_LEN {
            return Err(Error::Invalid("XChaCha20-Poly1305 tag must be 16 bytes"));
        }
        let (sub, n) = derive(&self.key, nonce);
        Ok((ChaCha20Poly1305::new(&*sub)?, n))
    }
}

impl Aead for XChaCha20Poly1305 {
    fn key_len(&self) -> usize {
        KEY_LEN
    }
    fn nonce_len(&self) -> usize {
        NONCE_LEN
    }
    fn tag_len(&self) -> usize {
        TAG_LEN
    }

    fn seal_detached(
        &self,
        nonce: &[u8],
        aad: &[u8],
        data: &mut [u8],
        tag: &mut [u8],
    ) -> Result<(), Error> {
        #[cfg(feature = "fips-mode")]
        crate::fips::restrict(false, NOT_APPROVED)?;
        let (inner, n) = self.inner(nonce, tag.len())?;
        inner.seal_detached(&n, aad, data, tag)
    }

    fn open_detached(
        &self,
        nonce: &[u8],
        aad: &[u8],
        data: &mut [u8],
        tag: &[u8],
    ) -> Result<(), Error> {
        #[cfg(feature = "fips-mode")]
        crate::fips::restrict(false, NOT_APPROVED)?;
        let (inner, n) = self.inner(nonce, tag.len())?;
        inner.open_detached(&n, aad, data, tag)
    }
}

#[cfg(test)]
#[allow(clippy::cast_possible_truncation, clippy::nonminimal_bool)]
mod tests {
    use super::*;

    fn hex(s: &str) -> alloc::vec::Vec<u8> {
        let d: alloc::vec::Vec<u8> = s.bytes().filter(u8::is_ascii_hexdigit).collect();
        d.chunks(2)
            .map(|p| u8::from_str_radix(core::str::from_utf8(p).unwrap(), 16).unwrap())
            .collect()
    }

    /// The `HChaCha20` example of the draft, appendix A.3.1, **as recalled** (the draft is not served); it also agrees with
    /// the oracle table of `tests/xchacha.rs`.
    #[test]
    fn hchacha20_recalled_example() {
        let key: [u8; 32] = core::array::from_fn(|i| i as u8);
        let nonce: [u8; 16] = hex("000000090000004a0000000031415927").try_into().unwrap();
        assert_eq!(
            hchacha20(&key, &nonce).to_vec(),
            hex("82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc")
        );
    }

    /// The AEAD example of the draft, appendix A.3.1, as recalled (see above).
    #[test]
    fn aead_recalled_example() {
        let key: alloc::vec::Vec<u8> = (0x80..=0x9f).collect();
        let nonce: alloc::vec::Vec<u8> = (0x40..=0x57).collect();
        let aad = hex("50515253c0c1c2c3c4c5c6c7");
        let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let a = XChaCha20Poly1305::new(&key).unwrap();
        let mut buf = pt.to_vec();
        buf.extend_from_slice(&[0u8; 16]);
        a.seal(&nonce, &aad, &mut buf).unwrap();
        assert_eq!(&buf[..8], &hex("bd6d179d3e83d43b")[..]);
        assert_eq!(
            &buf[pt.len()..],
            &hex("c0875924c1c7987947deafd8780acf49")[..]
        );
        assert_eq!(a.open(&nonce, &aad, &mut buf).unwrap(), pt.len());
        assert_eq!(&buf[..pt.len()], &pt[..]);
    }

    #[test]
    fn a_bad_nonce_tag_or_tamper_is_refused() {
        let a = XChaCha20Poly1305::new(&[7u8; 32]).unwrap();
        let mut d = [1u8; 8];
        let mut t = [0u8; 16];
        assert!(a.seal_detached(&[0u8; 12], b"", &mut d, &mut t).is_err());
        assert!(
            a.seal_detached(&[0u8; 24], b"", &mut d, &mut [0u8; 8])
                .is_err()
        );
        a.seal_detached(&[0u8; 24], b"x", &mut d, &mut t).unwrap();
        t[0] ^= 1;
        assert!(a.open_detached(&[0u8; 24], b"x", &mut d, &t).is_err());
        assert!(XChaCha20Poly1305::new(&[0u8; 31]).is_err());
    }
}
