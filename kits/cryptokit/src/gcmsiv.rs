//! AES-GCM-SIV (RFC 8452): nonce-misuse-resistant authenticated encryption over POLYVAL, as `AEAD_AES_128_GCM_SIV` and
//! `AEAD_AES_256_GCM_SIV` (RFC 8452 section 6): a 16- or 32-octet key-generating key, a 96-bit nonce, and a tag of 16
//! octets appended to the ciphertext. Plaintext and additional data are each at most `2^36` octets.
//!
//! [`Polyval`] is the authenticator of RFC 8452 section 3 on its own. It is computed with the constant-time carry-less
//! multiplier of GHASH (`crate::gcm`) through the identity of RFC 8452 section 3 and appendix A,
//! `POLYVAL(H, X_1, ...) = ByteReverse(GHASH(ByteReverse(H) * x, ByteReverse(X_1), ...))`: the field element of
//! `ByteReverse(X)` is the little-endian reading of `X` with its bits reversed, and `* x` is one doubling of the reflected
//! element. No table is indexed by `H`, and no branch depends on key or data.
//!
//! AES-GCM-SIV is not approved: it is refused in the `fips-mode` and by [`crate::policy::Policy::FIPS`].
//!
//! # Decryption releases nothing unauthenticated
//!
//! Decryption has to decrypt before it can compute the tag (RFC 8452 section 5, where plaintext "MUST NOT be output" until
//! the tag is confirmed). [`AesGcmSiv::open_detached`] decrypts in the caller's buffer, compares the tag in constant time
//! and, on a mismatch, applies the counter-mode keystream again, so that the buffer holds the ciphertext it was given.
//!
//! # Side channels
//!
//! The per-nonce authentication key and encryption key, the POLYVAL accumulator, the keystream and the tag are secret
//! and wiped. The only branches are on lengths.

use crate::aead::Aead;
use crate::aes::Aes;
use crate::ct;
use crate::error::Error;
use crate::gcm::{HKey, gf_mul};
use alloc::boxed::Box;

/// The nonce length: 96 bits.
pub const NONCE_LEN: usize = 12;
/// The tag length.
pub const TAG_LEN: usize = 16;
/// Longest plaintext and longest additional data, in octets (RFC 8452 section 4).
pub const MAX_LEN: u64 = 1 << 36;

/// Blocks of key-derived material, wiped when the guard drops.
struct Blocks<const M: usize>([[u8; 16]; M]);

impl<const M: usize> ct::Wipe for Blocks<M> {
    fn wipe(&mut self) {
        for b in &mut self.0 {
            ct::zeroize(b);
        }
    }
    #[cfg(test)]
    fn is_zero(&self) -> bool {
        self.0.iter().all(|b| b.iter().all(|&x| x == 0))
    }
}

/// The field element of `ByteReverse(block)` in the reflected representation of `crate::gcm`.
fn element(block: &[u8; 16]) -> u128 {
    u128::from_le_bytes(*block).reverse_bits()
}

/// POLYVAL (RFC 8452 section 3) under the field element `H`.
pub struct Polyval {
    key: Box<HKey>,
    y: u128,
}

impl core::fmt::Debug for Polyval {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Polyval{ key: <redacted> }")
    }
}

impl Polyval {
    /// Starts a computation under the key `h` (16 octets, the "message-authentication key").
    #[must_use]
    pub fn new(h: &[u8; 16]) -> Self {
        // ByteReverse(H) * x: one doubling of the reflected element, reduced by x^7 + x^2 + x + 1
        let mut e = element(h);
        let msb = e >> 127;
        e = (e << 1) ^ (0x87 & 0u128.wrapping_sub(msb));
        let key = HKey::new(e);
        e = 0;
        core::hint::black_box(&e);
        Self { key, y: 0 }
    }

    /// Absorbs one block `X_j`: `S_j = dot(S_{j-1} + X_j, H)`.
    pub fn update_block(&mut self, block: &[u8; 16]) {
        self.y = gf_mul(self.y ^ element(block), &self.key);
    }

    /// Absorbs `data`, zero-padded to a whole block at its end (as RFC 8452 section 4 pads the additional data and the
    /// plaintext).
    pub fn update_padded(&mut self, data: &[u8]) {
        for chunk in data.chunks(16) {
            let mut block = [0u8; 16];
            block[..chunk.len()].copy_from_slice(chunk);
            self.update_block(&block);
            ct::zeroize(&mut block);
        }
    }

    /// The result `S_s`.
    #[must_use]
    pub fn finalize(mut self) -> [u8; 16] {
        let out = self.y.reverse_bits().to_le_bytes();
        self.y = 0;
        core::hint::black_box(&self.y);
        out
    }
}

impl Drop for Polyval {
    fn drop(&mut self) {
        self.key.wipe();
        self.y = 0;
        core::hint::black_box(&self.y);
    }
}

/// AES-GCM-SIV keyed with a 16- or 32-octet key-generating key.
pub struct AesGcmSiv {
    kgk: Aes,
    key_len: usize,
}

impl core::fmt::Debug for AesGcmSiv {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("AesGcmSiv{ key: <redacted> }")
    }
}

/// The per-nonce keys of RFC 8452 section 4: the 128-bit authentication key and the encryption cipher.
struct NonceKeys {
    auth: ct::Secret<[u8; 16]>,
    enc: Aes,
}

impl AesGcmSiv {
    /// Builds the cipher from a 16- or 32-octet key-generating key.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for another key length (24-octet keys are not defined, RFC 8452 section 4);
    /// [`Error::Fips`] in the FIPS mode, which does not approve AES-GCM-SIV.
    pub fn new(key: &[u8]) -> Result<Self, Error> {
        #[cfg(feature = "fips-mode")]
        crate::fips::restrict(
            false,
            "FIPS mode: AES-GCM-SIV is not approved (not in SP 800-38)",
        )?;
        if key.len() != 16 && key.len() != 32 {
            return Err(Error::Invalid("AES-GCM-SIV key must be 16 or 32 octets"));
        }
        Ok(Self {
            kgk: Aes::new(key)?,
            key_len: key.len(),
        })
    }

    /// `derive_keys` of RFC 8452 section 4.
    fn derive(&self, nonce: &[u8]) -> Result<NonceKeys, Error> {
        let n = if self.key_len == 16 { 4 } else { 6 };
        let mut blocks = ct::Secret::new(Blocks([[0u8; 16]; 6]));
        for (i, b) in blocks.0.iter_mut().enumerate().take(n) {
            b[..4].copy_from_slice(&u32::try_from(i).unwrap_or(0).to_le_bytes());
            b[4..].copy_from_slice(nonce);
        }
        self.kgk.encrypt_blocks(&mut blocks.0[..n]);
        let mut auth = ct::Secret::new([0u8; 16]);
        auth[..8].copy_from_slice(&blocks.0[0][..8]);
        auth[8..].copy_from_slice(&blocks.0[1][..8]);
        let mut enc_key = ct::Secret::new([0u8; 32]);
        for (i, b) in blocks.0[2..n].iter().enumerate() {
            enc_key[8 * i..8 * i + 8].copy_from_slice(&b[..8]);
        }
        let enc = Aes::new(&enc_key[..self.key_len])?;
        Ok(NonceKeys { auth, enc })
    }

    fn check(nonce: &[u8], aad: &[u8], data: &[u8]) -> Result<(), Error> {
        if nonce.len() != NONCE_LEN {
            return Err(Error::Invalid("AES-GCM-SIV nonce must be 12 octets"));
        }
        if u64::try_from(data.len()).unwrap_or(u64::MAX) > MAX_LEN {
            return Err(Error::TooLong("AES-GCM-SIV plaintext"));
        }
        if u64::try_from(aad.len()).unwrap_or(u64::MAX) > MAX_LEN {
            return Err(Error::TooLong("AES-GCM-SIV additional data"));
        }
        Ok(())
    }

    /// The tag over `aad` and the plaintext `data` (RFC 8452 section 4).
    fn tag(keys: &NonceKeys, nonce: &[u8], aad: &[u8], plaintext: &[u8]) -> ct::Secret<[u8; 16]> {
        let mut pv = Polyval::new(&keys.auth);
        pv.update_padded(aad);
        pv.update_padded(plaintext);
        let mut lens = [0u8; 16];
        lens[..8].copy_from_slice(&(aad.len() as u64 * 8).to_le_bytes());
        lens[8..].copy_from_slice(&(plaintext.len() as u64 * 8).to_le_bytes());
        pv.update_block(&lens);
        let mut s = ct::Secret::new(pv.finalize());
        for (x, n) in s.iter_mut().zip(nonce) {
            *x ^= n;
        }
        s[15] &= 0x7f;
        keys.enc.encrypt_block(&mut s);
        s
    }

    /// `AES_CTR` of RFC 8452 section 4: a little-endian 32-bit counter in the first four octets of the block.
    fn ctr(keys: &NonceKeys, tag: &[u8; 16], data: &mut [u8]) {
        const GROUP: usize = 8;
        let mut counter = ct::Secret::new(*tag);
        counter[15] |= 0x80;
        let mut n = u32::from_le_bytes([counter[0], counter[1], counter[2], counter[3]]);
        let mut stream = ct::Secret::new(Blocks([[0u8; 16]; GROUP]));
        for run in data.chunks_mut(16 * GROUP) {
            let blocks = run.len().div_ceil(16);
            for b in stream.0.iter_mut().take(blocks) {
                b.copy_from_slice(&*counter);
                b[..4].copy_from_slice(&n.to_le_bytes());
                n = n.wrapping_add(1);
            }
            keys.enc.encrypt_blocks(&mut stream.0[..blocks]);
            for (d, k) in run.iter_mut().zip(stream.0.iter().flatten()) {
                *d ^= k;
            }
        }
    }

    /// Encrypts `data` in place and writes the 16-octet tag to `tag` (RFC 8452 section 4).
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a nonce not of 12 octets or a tag not of 16; [`Error::TooLong`] beyond `2^36` octets of
    /// either input. On error `data` is unchanged.
    pub fn seal_detached(
        &self,
        nonce: &[u8],
        aad: &[u8],
        data: &mut [u8],
        tag: &mut [u8],
    ) -> Result<(), Error> {
        Self::check(nonce, aad, data)?;
        if tag.len() != TAG_LEN {
            return Err(Error::Invalid("AES-GCM-SIV tag is 16 octets"));
        }
        let keys = self.derive(nonce)?;
        let t = Self::tag(&keys, nonce, aad, data);
        Self::ctr(&keys, &t, data);
        tag.copy_from_slice(&*t);
        Ok(())
    }

    /// Decrypts `data` in place if `tag` is correct (RFC 8452 section 5).
    ///
    /// # Errors
    ///
    /// As [`AesGcmSiv::seal_detached`], and [`Error::Invalid`] for a tag that does not verify; `data` is then the
    /// ciphertext it was.
    pub fn open_detached(
        &self,
        nonce: &[u8],
        aad: &[u8],
        data: &mut [u8],
        tag: &[u8],
    ) -> Result<(), Error> {
        Self::check(nonce, aad, data)?;
        let tag: &[u8; 16] = tag
            .try_into()
            .map_err(|_| Error::Invalid("AES-GCM-SIV tag is 16 octets"))?;
        let keys = self.derive(nonce)?;
        Self::ctr(&keys, tag, data);
        let expected = Self::tag(&keys, nonce, aad, data);
        if ct::eq(&*expected, tag) {
            Ok(())
        } else {
            Self::ctr(&keys, tag, data);
            Err(Error::Invalid("authentication failed"))
        }
    }

    /// [`AesGcmSiv::seal_detached`] after the rules of `policy`: AES-GCM-SIV allowed and the key at least
    /// `aes_min_key_len`.
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] for a refusal; otherwise as [`AesGcmSiv::seal_detached`].
    pub fn seal_detached_under_policy(
        &self,
        nonce: &[u8],
        aad: &[u8],
        data: &mut [u8],
        tag: &mut [u8],
        policy: &crate::policy::Policy,
    ) -> Result<(), Error> {
        self.check_policy(policy)?;
        self.seal_detached(nonce, aad, data, tag)
    }

    /// [`AesGcmSiv::open_detached`] after the rules of `policy`; see [`AesGcmSiv::seal_detached_under_policy`].
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] for a refusal; otherwise as [`AesGcmSiv::open_detached`].
    pub fn open_detached_under_policy(
        &self,
        nonce: &[u8],
        aad: &[u8],
        data: &mut [u8],
        tag: &[u8],
        policy: &crate::policy::Policy,
    ) -> Result<(), Error> {
        self.check_policy(policy)?;
        self.open_detached(nonce, aad, data, tag)
    }

    fn check_policy(&self, policy: &crate::policy::Policy) -> Result<(), Error> {
        policy.check_alg(crate::policy::Alg::AesGcmSiv)?;
        policy.check_aes_key(self.key_len)
    }
}

impl Aead for AesGcmSiv {
    fn key_len(&self) -> usize {
        self.key_len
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
        Self::seal_detached(self, nonce, aad, data, tag)
    }
    fn open_detached(
        &self,
        nonce: &[u8],
        aad: &[u8],
        data: &mut [u8],
        tag: &[u8],
    ) -> Result<(), Error> {
        Self::open_detached(self, nonce, aad, data, tag)
    }
}
