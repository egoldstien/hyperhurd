//! OCB3, the offset codebook authenticated-encryption mode of RFC 7253, over any 128-bit [`BlockCipher`], and
//! [`AesOcb`] for the nine parameter sets of RFC 7253 section 3.1 (`AEAD_AES_{128,192,256}_OCB_TAGLEN{128,96,64}`).
//!
//! The nonce is 1 to 15 octets (RFC 7253 section 3.1: `N_MIN` 1, `N_MAX` 15), must never repeat under one key, and this
//! type cannot enforce it. The tag is `TAGLEN` bits; this crate takes any whole number of octets from 1 to 16 (the RFC
//! allows any bit length up to 128; no named set uses a fraction of an octet). Plaintext, associated data and the number
//! of messages are unbounded by the RFC (`P_MAX`, `A_MAX` unbounded).
//!
//! Decryption cannot verify before it decrypts (the checksum is over the plaintext), so [`Ocb::open_detached`] decrypts,
//! compares the tag in constant time and, on a mismatch, re-encrypts the buffer so that it holds the ciphertext it was
//! given. The caller never keeps unauthenticated plaintext, and the buffer is unchanged on every error.
//!
//! The patent position of OCB is **unverified** here: the RFC text served has no patent statement (`docs/notes/
//! protocol-coverage.md`); the mode is not in any NIST publication and is refused in the `fips-mode` and by
//! [`crate::policy::Policy::FIPS`].
//!
//! # Side channels
//!
//! `L_*`, `L_$` and the `L_i` are key-derived and secret; they live in one wiping guard. The offsets, the checksum, the
//! pad and the hash sum are secret and wiped. The doubling is a shift with a masked reduction. The block counter, the
//! nonce, the lengths and so `ntz(i)` are public; the only branches are on them. The tag comparison is constant time.

use crate::aead::Aead;
use crate::blockcipher::{Batch, BlockCipher, xor_into};
use crate::ct;
use crate::error::Error;
use alloc::vec;
use alloc::vec::Vec;

/// The longest nonce, in octets (RFC 7253 section 3.1).
pub const MAX_NONCE_LEN: usize = 15;
/// The nonce length RFC 7253 sections 4 and A use for its examples and that [`AesOcb`] reports: 12 octets (96 bits).
pub const NONCE_LEN: usize = 12;
/// Blocks per batch.
const BATCH: usize = 32;
/// `L_0` to `L_63` are enough for `ntz(i)` of any `u64`.
const L_COUNT: usize = 64;

/// `double` of RFC 7253 section 2, branch free.
fn double(b: &mut [u8; 16]) {
    let msb = b[0] >> 7;
    let mut carry = 0u8;
    for x in b.iter_mut().rev() {
        let next = *x >> 7;
        *x = (*x << 1) | carry;
        carry = next;
    }
    b[15] ^= 0x87 & 0u8.wrapping_sub(msb);
}

/// OCB keyed with a 128-bit block cipher and a tag length.
pub struct Ocb<C: BlockCipher<Block = [u8; 16]>> {
    cipher: C,
    tag_len: usize,
    /// `L_*`, `L_$`, `L_0` ... `L_63`, 16 octets each.
    l: ct::Secret<Vec<u8>>,
}

impl<C: BlockCipher<Block = [u8; 16]>> core::fmt::Debug for Ocb<C> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Ocb{ key: <redacted> }")
    }
}

impl<C: BlockCipher<Block = [u8; 16]>> Ocb<C> {
    /// Derives the key-dependent values `L_*`, `L_$`, `L_i` from `cipher` for tags of `tag_len` octets.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] unless `tag_len` is 1 to 16; [`Error::Fips`] in the FIPS mode, which does not approve OCB.
    pub fn new(cipher: C, tag_len: usize) -> Result<Self, Error> {
        #[cfg(feature = "fips-mode")]
        crate::fips::restrict(
            false,
            "FIPS mode: AES-OCB is not approved (not in SP 800-38)",
        )?;
        if tag_len == 0 || tag_len > 16 {
            return Err(Error::Invalid("OCB tag must be 1 to 16 octets"));
        }
        let mut l = ct::Secret::new(vec![0u8; 16 * (2 + L_COUNT)]);
        let mut block = [0u8; 16];
        cipher.encrypt_block(&mut block);
        l[..16].copy_from_slice(&block);
        for i in 1..2 + L_COUNT {
            double(&mut block);
            l[16 * i..16 * (i + 1)].copy_from_slice(&block);
        }
        ct::zeroize(&mut block);
        Ok(Self { cipher, tag_len, l })
    }

    /// The tag length in octets.
    #[must_use]
    pub const fn tag_len(&self) -> usize {
        self.tag_len
    }

    fn l_star(&self) -> &[u8] {
        &self.l[..16]
    }

    fn l_dollar(&self) -> &[u8] {
        &self.l[16..32]
    }

    fn l_i(&self, i: u32) -> &[u8] {
        let at = 16 * (2 + i as usize);
        &self.l[at..at + 16]
    }

    /// `HASH(K, A)` of RFC 7253 section 4.1.
    fn hash(&self, aad: &[u8]) -> ct::Secret<[u8; 16]> {
        let mut sum = ct::Secret::new([0u8; 16]);
        let mut offset = ct::Secret::new([0u8; 16]);
        let mut index = 0u64;
        let mut blocks = Batch::<C, BATCH>::zero();
        let mut whole = aad.chunks_exact(16);
        let mut pending = true;
        while pending {
            let mut n = 0;
            for chunk in &mut whole {
                index += 1;
                xor_into(&mut *offset, self.l_i(index.trailing_zeros()));
                blocks.blocks[n] = *offset;
                xor_into(&mut blocks.blocks[n], chunk);
                n += 1;
                if n == BATCH {
                    break;
                }
            }
            self.cipher.encrypt_blocks(&mut blocks.blocks[..n]);
            for b in &blocks.blocks[..n] {
                xor_into(&mut *sum, b);
            }
            pending = n == BATCH;
        }
        let rest = whole.remainder();
        if !rest.is_empty() {
            xor_into(&mut *offset, self.l_star());
            let mut input = ct::Secret::new([0u8; 16]);
            input[..rest.len()].copy_from_slice(rest);
            input[rest.len()] = 0x80;
            xor_into(&mut *input, &*offset);
            self.cipher.encrypt_block(&mut input);
            xor_into(&mut *sum, &*input);
        }
        sum
    }

    /// `Offset_0` from the nonce (RFC 7253 section 4.2, "Nonce-dependent and per-encryption variables").
    fn initial_offset(&self, nonce: &[u8]) -> ct::Secret<[u8; 16]> {
        let mut block = ct::Secret::new([0u8; 16]);
        // Nonce = num2str(TAGLEN mod 128, 7) || zeros(120 - bitlen(N)) || 1 || N
        let tag_bits = (self.tag_len * 8) % 128;
        block[0] = u8::try_from(tag_bits).unwrap_or(0) << 1;
        block[15 - nonce.len()] |= 1;
        block[16 - nonce.len()..].copy_from_slice(nonce);
        let bottom = usize::from(block[15] & 0x3f);
        block[15] &= 0xc0;
        self.cipher.encrypt_block(&mut block);
        // Stretch = Ktop || (Ktop[1..64] xor Ktop[9..72])
        let mut stretch = ct::Secret::new([0u8; 24]);
        stretch[..16].copy_from_slice(&*block);
        for i in 0..8 {
            stretch[16 + i] = block[i] ^ block[i + 1];
        }
        let (bytes, bits) = (bottom / 8, bottom % 8);
        let mut offset = ct::Secret::new([0u8; 16]);
        for i in 0..16 {
            let hi = u16::from(stretch[i + bytes]) << bits;
            let lo = u16::from(stretch[i + bytes + 1]) >> (8 - bits);
            offset[i] = u8::try_from((hi | lo) & 0xff).unwrap_or(0);
        }
        offset
    }

    /// Encrypts or decrypts `data` in place and returns the full 16-octet tag.
    fn crypt(
        &self,
        nonce: &[u8],
        aad: &[u8],
        data: &mut [u8],
        decrypt: bool,
    ) -> Result<ct::Secret<[u8; 16]>, Error> {
        self.cipher.mode_gate(decrypt)?;
        if nonce.is_empty() || nonce.len() > MAX_NONCE_LEN {
            return Err(Error::Invalid("OCB nonce must be 1 to 15 octets"));
        }
        let mut offset = self.initial_offset(nonce);
        let mut checksum = ct::Secret::new([0u8; 16]);
        let mut index = 0u64;
        let mut offsets = Batch::<C, BATCH>::zero();
        let mut work = Batch::<C, BATCH>::zero();
        let whole = data.len() / 16 * 16;
        let (body, tail) = data.split_at_mut(whole);
        for run in body.chunks_mut(16 * BATCH) {
            let n = run.len() / 16;
            for (j, chunk) in run.chunks_exact(16).enumerate() {
                index += 1;
                xor_into(&mut *offset, self.l_i(index.trailing_zeros()));
                offsets.blocks[j] = *offset;
                work.blocks[j].copy_from_slice(chunk);
                if !decrypt {
                    xor_into(&mut *checksum, &work.blocks[j]);
                }
                xor_into(&mut work.blocks[j], &offsets.blocks[j]);
            }
            if decrypt {
                self.cipher.decrypt_blocks(&mut work.blocks[..n]);
            } else {
                self.cipher.encrypt_blocks(&mut work.blocks[..n]);
            }
            for (j, chunk) in run.chunks_exact_mut(16).enumerate() {
                xor_into(&mut work.blocks[j], &offsets.blocks[j]);
                if decrypt {
                    xor_into(&mut *checksum, &work.blocks[j]);
                }
                chunk.copy_from_slice(&work.blocks[j]);
            }
        }
        if !tail.is_empty() {
            xor_into(&mut *offset, self.l_star());
            let mut pad = ct::Secret::new(*offset);
            self.cipher.encrypt_block(&mut pad);
            let mut last = ct::Secret::new([0u8; 16]);
            last[..tail.len()].copy_from_slice(tail);
            if !decrypt {
                xor_into(&mut *checksum, &*last);
                checksum[tail.len()] ^= 0x80;
            }
            for (d, p) in tail.iter_mut().zip(pad.iter()) {
                *d ^= p;
            }
            if decrypt {
                last[..tail.len()].copy_from_slice(tail);
                xor_into(&mut *checksum, &*last);
                checksum[tail.len()] ^= 0x80;
            }
        }
        // Tag = ENCIPHER(K, Checksum xor Offset xor L_$) xor HASH(K, A)
        xor_into(&mut *checksum, &*offset);
        xor_into(&mut *checksum, self.l_dollar());
        self.cipher.encrypt_block(&mut checksum);
        let h = self.hash(aad);
        xor_into(&mut *checksum, &*h);
        Ok(checksum)
    }

    /// Encrypts `data` in place and writes the tag, [`Ocb::tag_len`] octets, to `tag` (RFC 7253 section 4.2).
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a nonce not of 1 to 15 octets or a `tag` of the wrong length. On error `data` is unchanged.
    pub fn seal_detached(
        &self,
        nonce: &[u8],
        aad: &[u8],
        data: &mut [u8],
        tag: &mut [u8],
    ) -> Result<(), Error> {
        if tag.len() != self.tag_len {
            return Err(Error::Invalid("OCB tag length"));
        }
        let full = self.crypt(nonce, aad, data, false)?;
        tag.copy_from_slice(&full[..self.tag_len]);
        Ok(())
    }

    /// Decrypts `data` in place if `tag` is correct (RFC 7253 section 4.3).
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a nonce not of 1 to 15 octets, a `tag` of the wrong length or one that does not verify
    /// (the same error). On error `data` is the ciphertext it was.
    pub fn open_detached(
        &self,
        nonce: &[u8],
        aad: &[u8],
        data: &mut [u8],
        tag: &[u8],
    ) -> Result<(), Error> {
        if tag.len() != self.tag_len {
            return Err(Error::Invalid("OCB tag length"));
        }
        let full = self.crypt(nonce, aad, data, true)?;
        if ct::eq(&full[..self.tag_len], tag) {
            return Ok(());
        }
        // restore the ciphertext: encryption is the inverse of the decryption just made
        drop(self.crypt(nonce, aad, data, false)?);
        Err(Error::Invalid("authentication failed"))
    }
}

/// AES-OCB with a tag of 1 to 16 octets: the `AEAD_AES_*_OCB_TAGLEN*` sets of RFC 7253 section 3.1 are 16, 12 and 8.
pub struct AesOcb {
    ocb: Ocb<crate::aes::Aes>,
    key_len: usize,
}

impl core::fmt::Debug for AesOcb {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("AesOcb{ key: <redacted> }")
    }
}

impl AesOcb {
    /// Builds the cipher from a 16-, 24- or 32-octet `key` and a tag of `tag_len` octets.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for another key length or a tag not of 1 to 16 octets.
    pub fn new(key: &[u8], tag_len: usize) -> Result<Self, Error> {
        let aes = crate::aes::Aes::new(key)?;
        Ok(Self {
            ocb: Ocb::new(aes, tag_len)?,
            key_len: key.len(),
        })
    }

    /// [`Aead::seal_detached`] after the rules of `policy`: AES-OCB allowed, the key at least `aes_min_key_len` and the
    /// tag at least `aead_min_tag_len`.
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] for a refusal; otherwise as [`Aead::seal_detached`].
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

    /// [`Aead::open_detached`] after the rules of `policy`; see [`AesOcb::seal_detached_under_policy`].
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] for a refusal; otherwise as [`Aead::open_detached`].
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
        policy.check_alg(crate::policy::Alg::AesOcb)?;
        policy.check_aes_key(self.key_len)?;
        policy.check_aead_tag(self.ocb.tag_len)
    }
}

impl Aead for AesOcb {
    fn key_len(&self) -> usize {
        self.key_len
    }
    fn nonce_len(&self) -> usize {
        NONCE_LEN
    }
    fn tag_len(&self) -> usize {
        self.ocb.tag_len
    }
    fn seal_detached(
        &self,
        nonce: &[u8],
        aad: &[u8],
        data: &mut [u8],
        tag: &mut [u8],
    ) -> Result<(), Error> {
        self.ocb.seal_detached(nonce, aad, data, tag)
    }
    fn open_detached(
        &self,
        nonce: &[u8],
        aad: &[u8],
        data: &mut [u8],
        tag: &[u8],
    ) -> Result<(), Error> {
        self.ocb.open_detached(nonce, aad, data, tag)
    }
}
