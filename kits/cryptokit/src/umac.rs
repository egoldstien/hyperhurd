//! UMAC (RFC 4418): the message authentication code of Black, Halevi, Krawczyk, Krovetz and Rogaway, in its four tag
//! lengths UMAC-32, UMAC-64, UMAC-96 and UMAC-128, over AES with a 128-bit key. `OpenSSH` names two of them for SSH
//! (`umac-64@openssh.com` and `umac-128@openssh.com`; the SSH names were not read from a served registry).
//!
//! # Construction
//!
//! A tag is `UHASH(K, M, taglen) xor PDF(K, Nonce, taglen)` (RFC 4418 section 4.1). The universal hash UHASH has three
//! layers: L1-HASH cuts the message into 1024-octet chunks and hashes each with NH (section 5.2), L2-HASH rehashes
//! the NH outputs with the polynomial hash POLY modulo `2^64 - 59` and, past `2^17` octets of NH output, modulo
//! `2^128 - 159` (section 5.3), and L3-HASH is an inner product modulo `2^36 - 5` that leaves 32 bits (section 5.4). A
//! tag of `4 * n` octets runs `n` iterations that share most of the L1 key. The KDF (section 3.2) and the PDF (section
//! 3.3) are AES in a counter-like construction.
//!
//! # What is accepted
//!
//! * A key of 16 octets (AES-128: "unless specified otherwise, AES with 128-bit keys shall be assumed", section 3.1;
//!   RFC 4418 allows another block cipher only by agreement of the parties, which this module does not offer).
//! * A tag length of 4, 8, 12 or 16 octets, fixed per key (section 6.5: a key must have an associated and immutable tag
//!   length, so [`Umac::verify`] compares the whole tag and never a prefix).
//! * A nonce of 1 to 16 octets (section 4.1). **A nonce must not repeat under one key** (section 6.3): UMAC is a
//!   Wegman-Carter MAC, and two messages under one nonce reveal the pad. The module does not track nonces.
//! * A message of whole octets of any length (the RFC allows fewer than `2^67` bits and bit strings are zero-padded to
//!   octets, section 2.1; this crate's messages are octet strings).
//!
//! # Side channels
//!
//! RFC 4418 section 6.6 names the POLY range test as the place where timing can leak. The comparison of a message word
//! with `maxwordrange` is done without a branch here: the three candidate updates of the polynomial are all computed and
//! one is chosen by a mask, and the modular reductions are folds with a branch-free final subtraction (no `%` and no
//! division, so no variable-time library call). NH multiplies key words with message words in `u64` products
//! (`32 x 32 -> 64` bits), which are constant time on the targets this crate is built for (x86-64 and AArch64); a target
//! whose multiplier takes longer for small operands (some small Arm cores) would leak, and the limit is not tested. The
//! compiler is free to rewrite any of this (see `ct.rs`); no output of the build was inspected. Lengths are public. The
//! derived key material (the L1, L2 and L3 keys, the PDF key), the NH and POLY intermediate values and the copy of a
//! short last chunk are held in wiping guards.

#![allow(
    clippy::cast_possible_truncation,
    clippy::many_single_char_names,
    clippy::doc_markdown,
    clippy::similar_names,
    reason = "names follow the specification; the narrowing casts take a low half or a length that is below the type on purpose"
)]

use alloc::vec::Vec;

use crate::aes::Aes;
use crate::ct;
use crate::error::Error;

/// The key of UMAC over AES-128, in octets.
pub const KEY_LEN: usize = 16;
/// The longest nonce, the block length of AES (RFC 4418 section 4.1).
pub const MAX_NONCE_LEN: usize = 16;
/// The octets NH hashes at once (section 5.2.1).
const CHUNK: usize = 1024;
/// `prime(36) = 2^36 - 5` (section 2.2).
const P36: u64 = (1 << 36) - 5;
/// `prime(64) = 2^64 - 59`.
const P64: u64 = u64::MAX - 58;
/// `prime(128) = 2^128 - 159`.
const P128: u128 = u128::MAX - 158;
/// `2^64 - 2^32`, the `maxwordrange` of POLY-64 (section 5.3.1).
const MAX_WORD_64: u64 = u64::MAX - 0xffff_ffff;
/// `2^128 - 2^96`, the `maxwordrange` of POLY-128.
const MAX_WORD_128: u128 = u128::MAX - ((1u128 << 96) - 1);
/// `Mask64` of section 5.3.1.
const MASK_64: u64 = 0x01ff_ffff_01ff_ffff;
/// `Mask128`.
const MASK_128: u128 = 0x01ff_ffff_01ff_ffff_01ff_ffff_01ff_ffff;
/// Words of NH output above which L2-HASH switches to the 128-bit prime: `2^17` octets of 8-octet words.
const POLY64_WORDS: usize = 1 << 14;

/// A UMAC key of one tag length: the derived L1, L2 and L3 keys and the PDF key (RFC 4418 sections 3.2 and 5.1).
pub struct Umac {
    taglen: usize,
    /// `AES_K'` with `K' = KDF(K, 0, KEYLEN)`, the PDF's cipher (section 3.3.1).
    pdf: Aes,
    l1: ct::Secret<Vec<u8>>,
    l2: ct::Secret<Vec<u8>>,
    l3k1: ct::Secret<Vec<u8>>,
    l3k2: ct::Secret<Vec<u8>>,
}

impl core::fmt::Debug for Umac {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Umac{{ taglen: {}, key: <redacted> }}", self.taglen)
    }
}

/// `KDF(K, index, numbytes)` of section 3.2.1 written into `out`: AES of `index || counter` for counter 1, 2, ...
fn kdf(aes: &Aes, index: u64, out: &mut [u8]) {
    let mut block = ct::Secret::new([0u8; 16]);
    let mut counter = 0u64;
    for chunk in out.chunks_mut(16) {
        counter += 1;
        block[..8].copy_from_slice(&index.to_be_bytes());
        block[8..].copy_from_slice(&counter.to_be_bytes());
        aes.encrypt_block(&mut block);
        chunk.copy_from_slice(&block[..chunk.len()]);
    }
}

/// A zeroed buffer of the final size in a wiping guard (no later growth: a `Vec` that grew would leave its old
/// allocation unwiped).
fn buffer(len: usize) -> ct::Secret<Vec<u8>> {
    ct::Secret::new(alloc::vec![0u8; len])
}

impl Umac {
    /// Derives the keys of `taglen`-octet UMAC from `key` (RFC 4418 section 5.1: L1Key, L2Key, L3Key1 and L3Key2 from
    /// the KDF at indices 1 to 4, and the PDF key at index 0).
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a key that is not 16 octets or a tag length that is not 4, 8, 12 or 16;
    /// [`Error::Fips`] in the FIPS mode, which does not approve UMAC.
    pub fn new(key: &[u8], taglen: usize) -> Result<Self, Error> {
        #[cfg(feature = "fips-mode")]
        crate::fips::restrict(
            false,
            "FIPS mode: UMAC is not approved (not in any NIST publication, no self-test)",
        )?;
        if key.len() != KEY_LEN {
            return Err(Error::Invalid("UMAC key must be 16 octets"));
        }
        if !matches!(taglen, 4 | 8 | 12 | 16) {
            return Err(Error::Invalid("UMAC tag length must be 4, 8, 12 or 16"));
        }
        let iters = taglen / 4;
        let aes = Aes::new(key)?;
        let mut pdf_key = ct::Secret::new([0u8; 16]);
        kdf(&aes, 0, &mut *pdf_key);
        let pdf = Aes::new(&*pdf_key)?;
        let mut l1 = buffer(CHUNK + (iters - 1) * 16);
        let mut l2 = buffer(iters * 24);
        let mut l3k1 = buffer(iters * 64);
        let mut l3k2 = buffer(iters * 4);
        kdf(&aes, 1, &mut l1);
        kdf(&aes, 2, &mut l2);
        kdf(&aes, 3, &mut l3k1);
        kdf(&aes, 4, &mut l3k2);
        Ok(Self {
            taglen,
            pdf,
            l1,
            l2,
            l3k1,
            l3k2,
        })
    }

    /// [`Umac::new`] after the rules of `policy`: UMAC allowed ([`crate::policy::Alg::Umac`]), the key at least
    /// `mac_min_key_len` and the tag at least `mac_min_tag_len` octets.
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] for a refusal; otherwise as [`Umac::new`].
    pub fn new_under_policy(
        key: &[u8],
        taglen: usize,
        policy: &crate::policy::Policy,
    ) -> Result<Self, Error> {
        policy.check_alg(crate::policy::Alg::Umac)?;
        policy.check_mac_key(key.len())?;
        policy.check_mac_tag(taglen)?;
        Self::new(key, taglen)
    }

    /// The tag length this key makes, in octets.
    #[must_use]
    pub const fn tag_len(&self) -> usize {
        self.taglen
    }

    /// `UMAC(K, M, Nonce, taglen)` of section 4.1 written into `out`, which must be [`Umac::tag_len`] octets.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a nonce of 0 or more than 16 octets, or an `out` of the wrong length.
    pub fn tag_into(&self, nonce: &[u8], message: &[u8], out: &mut [u8]) -> Result<(), Error> {
        if out.len() != self.taglen {
            return Err(Error::Invalid("UMAC output must be the tag length"));
        }
        let pad = self.pdf_pad(nonce)?;
        let hash = self.uhash(message);
        for ((o, h), p) in out
            .iter_mut()
            .zip(&hash[..self.taglen])
            .zip(&pad[..self.taglen])
        {
            *o = h ^ p;
        }
        Ok(())
    }

    /// The tag of `message` under `nonce`.
    ///
    /// # Errors
    ///
    /// As [`Umac::tag_into`].
    pub fn tag(&self, nonce: &[u8], message: &[u8]) -> Result<Vec<u8>, Error> {
        let mut out = alloc::vec![0u8; self.taglen];
        self.tag_into(nonce, message, &mut out)?;
        Ok(out)
    }

    /// Checks `tag` in constant time. The whole tag is compared: a prefix is refused (section 6.5).
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a nonce that is out of range, a tag of another length, or a tag that does not match
    /// (the last two are one error, so that the cause is no oracle).
    pub fn verify(&self, nonce: &[u8], message: &[u8], tag: &[u8]) -> Result<(), Error> {
        let mut full = ct::Secret::new([0u8; 16]);
        self.tag_into(nonce, message, &mut full[..self.taglen])?;
        if ct::eq(&full[..self.taglen], tag) {
            Ok(())
        } else {
            Err(Error::Invalid("UMAC tag does not match"))
        }
    }

    /// [`Umac::verify`] after the rules of `policy`: UMAC allowed and the tag at least `mac_min_tag_len` octets.
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] for a refusal; otherwise as [`Umac::verify`].
    pub fn verify_under_policy(
        &self,
        nonce: &[u8],
        message: &[u8],
        tag: &[u8],
        policy: &crate::policy::Policy,
    ) -> Result<(), Error> {
        policy.check_alg(crate::policy::Alg::Umac)?;
        policy.check_mac_tag(tag.len())?;
        self.verify(nonce, message, tag)
    }

    /// `PDF(K, Nonce, taglen)` of section 3.3.1, left-aligned in a 16-octet block.
    fn pdf_pad(&self, nonce: &[u8]) -> Result<ct::Secret<[u8; 16]>, Error> {
        if nonce.is_empty() || nonce.len() > MAX_NONCE_LEN {
            return Err(Error::Invalid("UMAC nonce must be 1 to 16 octets"));
        }
        let mut block = ct::Secret::new([0u8; 16]);
        block[..nonce.len()].copy_from_slice(nonce);
        // for a 4- or 8-octet tag the low bit(s) of the nonce choose the part of one cipher block: `index` is the
        // integer of the nonce modulo 16 / taglen, which (a power of two) is the last octet's low bits
        let mut index = 0usize;
        if self.taglen <= 8 {
            index = usize::from(nonce[nonce.len() - 1]) % (16 / self.taglen);
            block[nonce.len() - 1] ^= index as u8;
        }
        self.pdf.encrypt_block(&mut block);
        let mut pad = ct::Secret::new([0u8; 16]);
        let start = index * self.taglen;
        pad[..self.taglen].copy_from_slice(&block[start..start + self.taglen]);
        Ok(pad)
    }

    /// `UHASH(K, M, taglen)` of section 5.1, left-aligned in a 16-octet block.
    fn uhash(&self, message: &[u8]) -> ct::Secret<[u8; 16]> {
        let mut out = ct::Secret::new([0u8; 16]);
        for i in 0..self.taglen / 4 {
            let a = l1_hash(&self.l1[i * 16..i * 16 + CHUNK], message);
            let mut b = ct::Secret::new([0u8; 16]);
            if message.len() <= CHUNK {
                // B = zeroes(8) || A
                b[8..].copy_from_slice(&a[0].to_be_bytes());
            } else {
                l2_hash(&self.l2[i * 24..(i + 1) * 24], &a, &mut b);
            }
            let l3 = l3_hash(
                &self.l3k1[i * 64..(i + 1) * 64],
                &self.l3k2[i * 4..(i + 1) * 4],
                &b,
            );
            out[i * 4..(i + 1) * 4].copy_from_slice(&l3);
        }
        out
    }
}

/// `NH(K, M)` of section 5.2.2 over `message` (a multiple of 32 octets, at most 1024), with the words of the message
/// read little-endian (what ENDIAN-SWAP does) and the words of the key big-endian.
fn nh(key: &[u8], message: &[u8]) -> u64 {
    let mut y = 0u64;
    for (m, k) in message.chunks_exact(32).zip(key.chunks_exact(32)) {
        let mw =
            |j: usize| u32::from_le_bytes([m[4 * j], m[4 * j + 1], m[4 * j + 2], m[4 * j + 3]]);
        let kw =
            |j: usize| u32::from_be_bytes([k[4 * j], k[4 * j + 1], k[4 * j + 2], k[4 * j + 3]]);
        for j in 0..4 {
            let a = mw(j).wrapping_add(kw(j));
            let b = mw(j + 4).wrapping_add(kw(j + 4));
            y = y.wrapping_add(u64::from(a).wrapping_mul(u64::from(b)));
        }
    }
    y
}

/// `L1-HASH(K, M)` of section 5.2.1: one 64-bit word per chunk, `NH + bit length` modulo `2^64`.
fn l1_hash(key: &[u8], message: &[u8]) -> ct::Secret<Vec<u64>> {
    let words = message.len().div_ceil(CHUNK).max(1);
    let mut y = ct::Secret::new(Vec::with_capacity(words));
    let mut chunks = message.chunks(CHUNK);
    for _ in 1..words {
        // every chunk but the last is whole
        let chunk = chunks.next().unwrap_or(&[]);
        y.push(nh(key, chunk).wrapping_add((CHUNK * 8) as u64));
    }
    // the last chunk (the empty message is one empty chunk): zeropad to 32 octets, at least 32
    let last = chunks.next().unwrap_or(&[]);
    let mut padded = ct::Secret::new([0u8; CHUNK]);
    padded[..last.len()].copy_from_slice(last);
    let padded_len = last.len().div_ceil(32).max(1) * 32;
    y.push(nh(key, &padded[..padded_len]).wrapping_add((last.len() * 8) as u64));
    y
}

/// `x mod (2^64 - 59)` for `x < 2^122`, by folding `2^64` into 59 and a branch-free last subtraction.
fn reduce64(x: u128) -> u64 {
    const LOW: u128 = u64::MAX as u128;
    let x = (x & LOW) + (x >> 64) * 59;
    let x = ((x & LOW) + (x >> 64) * 59) as u64;
    let (d, borrow) = x.overflowing_sub(P64);
    ct::select_u64(borrow, x, d)
}

/// `(k * y + add) mod (2^64 - 59)` for `k < 2^57`, `y < 2^64`.
fn mac64(k: u64, y: u64, add: u64) -> u64 {
    reduce64(u128::from(k) * u128::from(y) + u128::from(add))
}

/// The product of two 128-bit integers as `(high, low)` halves.
fn mul_wide(a: u128, b: u128) -> (u128, u128) {
    const LOW: u128 = u64::MAX as u128;
    let (a0, a1) = (a & LOW, a >> 64);
    let (b0, b1) = (b & LOW, b >> 64);
    let p00 = a0 * b0;
    let p01 = a0 * b1;
    let p10 = a1 * b0;
    let p11 = a1 * b1;
    let mid = (p00 >> 64) + (p01 & LOW) + (p10 & LOW);
    let lo = (p00 & LOW) | ((mid & LOW) << 64);
    let hi = p11 + (p01 >> 64) + (p10 >> 64) + (mid >> 64);
    (hi, lo)
}

/// `(k * y + add) mod (2^128 - 159)` for `k < 2^121`, `y < 2^128`: fold `2^128` into 159 twice, then one branch-free
/// subtraction of the prime.
fn mac128(k: u128, y: u128, add: u128) -> u128 {
    let (hi, lo) = mul_wide(k, y);
    let (lo, carry) = lo.overflowing_add(add);
    let hi = hi + u128::from(carry);
    // hi * 159 + lo
    let (h2, l2) = mul_wide(hi, 159);
    let (s, carry) = lo.overflowing_add(l2);
    let c = h2 + u128::from(carry);
    // c is at most a few units: fold it again
    let (s, carry) = s.overflowing_add(159 * c);
    let s = s + 159 * u128::from(carry);
    let (d, borrow) = s.overflowing_sub(P128);
    let m = 0u128.wrapping_sub(u128::from(borrow));
    (s & m) | (d & !m)
}

/// `POLY(64, 2^64 - 2^32, k, M)` of section 5.3.2 over 64-bit words.
fn poly64(k: u64, words: &[u64]) -> u64 {
    let marker = P64 - 1;
    let mut y = 1u64;
    for &m in words {
        // m >= maxwordrange: the three updates are all computed, and the mask picks one
        let (_, below) = m.overflowing_sub(MAX_WORD_64);
        let mask = 0u64.wrapping_sub(u64::from(below));
        let plain = mac64(k, y, m);
        let first = mac64(k, y, marker);
        let both = mac64(k, first, m.wrapping_sub(u64::MAX - P64 + 1));
        y = (plain & mask) | (both & !mask);
    }
    y
}

/// `POLY(128, 2^128 - 2^96, k, M)` over 128-bit words, given as pairs of 64-bit words, high first.
fn poly128(k: u128, words: &[u64]) -> u128 {
    let marker = P128 - 1;
    let offset = u128::MAX - P128 + 1;
    let mut y = 1u128;
    for pair in words.chunks_exact(2) {
        let m = u128::from(pair[0]) << 64 | u128::from(pair[1]);
        let (_, below) = m.overflowing_sub(MAX_WORD_128);
        let mask = 0u128.wrapping_sub(u128::from(below));
        let plain = mac128(k, y, m);
        let first = mac128(k, y, marker);
        let both = mac128(k, first, m.wrapping_sub(offset));
        y = (plain & mask) | (both & !mask);
    }
    y
}

/// `L2-HASH(K, M)` of section 5.3.1 over the L1 output `a` (words of 8 octets), written into `out` (16 octets).
fn l2_hash(key: &[u8], a: &[u64], out: &mut [u8; 16]) {
    let word = |s: &[u8]| {
        let mut w = [0u8; 8];
        w.copy_from_slice(s);
        u64::from_be_bytes(w)
    };
    // k64, then the two halves of k128, masked (section 5.3.1 step 1)
    let mut keys = ct::Secret::new([0u64; 3]);
    keys[0] = word(&key[..8]) & MASK_64;
    keys[1] = word(&key[8..16]) & (MASK_128 >> 64) as u64;
    keys[2] = word(&key[16..24]) & MASK_128 as u64;
    let y = if a.len() <= POLY64_WORDS {
        u128::from(poly64(keys[0], a))
    } else {
        let (head, tail) = a.split_at(POLY64_WORDS);
        let y = poly64(keys[0], head);
        // M_2 = zeropad(tail || 0x80, 16), read as 128-bit words, behind uint2str(y, 16)
        let mut words = ct::Secret::new(Vec::<u64>::with_capacity(2 + tail.len() + 2));
        words.push(0);
        words.push(y);
        words.extend_from_slice(tail);
        if tail.len() % 2 == 0 {
            words.push(0x8000_0000_0000_0000);
            words.push(0);
        } else {
            words.push(0x8000_0000_0000_0000);
        }
        poly128(u128::from(keys[1]) << 64 | u128::from(keys[2]), &words)
    };
    out.copy_from_slice(&y.to_be_bytes());
}

/// `x mod (2^36 - 5)` for any `x < 2^64`, folded, with a branch-free last subtraction.
fn reduce36(x: u64) -> u64 {
    const LOW: u64 = (1 << 36) - 1;
    let x = (x & LOW) + (x >> 36) * 5;
    let x = (x & LOW) + (x >> 36) * 5;
    let (d, borrow) = x.overflowing_sub(P36);
    ct::select_u64(borrow, x, d)
}

/// `L3-HASH(K1, K2, M)` of section 5.4.1: the inner product of the eight 16-bit words of `m` with eight keys
/// modulo `2^36 - 5`, the low 32 bits, exclusive-ored with `K2`.
fn l3_hash(k1: &[u8], k2: &[u8], m: &[u8; 16]) -> [u8; 4] {
    let mut y = 0u64;
    for i in 0..8 {
        let mi = u64::from(u16::from_be_bytes([m[2 * i], m[2 * i + 1]]));
        let mut kb = [0u8; 8];
        kb.copy_from_slice(&k1[8 * i..8 * i + 8]);
        let ki = reduce36(u64::from_be_bytes(kb));
        y += mi * ki;
    }
    let y = (reduce36(y) as u32).to_be_bytes();
    [y[0] ^ k2[0], y[1] ^ k2[1], y[2] ^ k2[2], y[3] ^ k2[3]]
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &[u8; 16] = b"abcdefghijklmnop";
    const NONCE: &[u8; 8] = b"bcdefghi";

    fn hex(bytes: &[u8]) -> alloc::string::String {
        use core::fmt::Write;
        let mut s = alloc::string::String::new();
        for b in bytes {
            write!(s, "{b:02X}").unwrap();
        }
        s
    }

    fn be(s: &[u8]) -> u64 {
        s.iter().fold(0u64, |a, &b| a << 8 | u64::from(b))
    }

    /// RFC 4418 appendix: the keys of the 64-bit tag under the example key (iterations 1 and 2).
    #[test]
    fn the_derived_keys_match_the_rfc_appendix() {
        let u = Umac::new(KEY, 8).unwrap();
        // NH key words K_1 .. K_5 and K_256, per iteration
        for (it, words) in [
            (
                0usize,
                [
                    0xACD7_9B4Fu32,
                    0x6EDA_0D0E,
                    0x1625_B603,
                    0x84F9_FC93,
                    0xC6DF_ECA2,
                ],
            ),
            (
                1,
                [
                    0xC6DF_ECA2,
                    0x964A_710D,
                    0xAD7E_DE4D,
                    0xA1D3_935E,
                    0x62EC_8672,
                ],
            ),
        ] {
            let k = &u.l1[it * 16..it * 16 + 1024];
            for (j, w) in words.iter().enumerate() {
                assert_eq!(
                    be(&k[4 * j..4 * j + 4]),
                    u64::from(*w),
                    "K_{} of iteration {}",
                    j + 1,
                    it + 1
                );
            }
        }
        assert_eq!(be(&u.l1[1020..1024]), 0x0BF0_F56C);
        assert_eq!(be(&u.l1[16 + 1020..16 + 1024]), 0x744C_294F);
        // k64 of L2-HASH
        assert_eq!(be(&u.l2[0..8]) & MASK_64, 0x0094_B8DD_0137_BEF8);
        assert_eq!(be(&u.l2[24..32]) & MASK_64, 0x0103_6F4D_000E_7E72);
        // k_5 .. k_8 of L3-HASH and K2
        let ks =
            |it: usize, i: usize| reduce36(be(&u.l3k1[it * 64 + 8 * (i - 1)..it * 64 + 8 * i]));
        for (it, expect) in [
            (
                0usize,
                [
                    0x05_6533_C3A8u64,
                    0x07_591E_062E,
                    0x0C_2D30_F89D,
                    0x04_6786_437C,
                ],
            ),
            (
                1,
                [
                    0x05_04BF_4D4E,
                    0x01_26E9_22FF,
                    0x03_0C03_99E2,
                    0x04_C1CB_8FED,
                ],
            ),
        ] {
            for (n, e) in expect.iter().enumerate() {
                assert_eq!(ks(it, 5 + n), *e, "k_{} of iteration {}", 5 + n, it + 1);
            }
        }
        assert_eq!(be(&u.l3k2[0..4]), 0x2E79_F461);
        assert_eq!(be(&u.l3k2[4..8]), 0xA74C_03AA);
    }

    /// RFC 4418 appendix: the layer outputs and the pad for `'abc' * 500` with a 64-bit tag.
    #[test]
    fn the_layers_match_the_rfc_appendix() {
        let u = Umac::new(KEY, 8).unwrap();
        let message: Vec<u8> = b"abc".iter().copied().cycle().take(1500).collect();
        let expect = [
            (
                "E6096F94EDC45CAC1BEDCD0E7FDAA906",
                "0000000000000000A6C537D7986FA4AA",
                "05F86309",
            ),
            (
                "2665EAD321CFAE79C82F3B90261641E5",
                "00000000000000001D79EAF247B394BF",
                "DF9AD858",
            ),
        ];
        for (i, (l1, l2, l3)) in expect.iter().enumerate() {
            let a = l1_hash(&u.l1[i * 16..i * 16 + 1024], &message);
            assert_eq!(a.len(), 2);
            let mut bytes = Vec::new();
            for w in a.iter() {
                bytes.extend_from_slice(&w.to_be_bytes());
            }
            assert_eq!(hex(&bytes), *l1, "L1-HASH of iteration {}", i + 1);
            let mut b = [0u8; 16];
            l2_hash(&u.l2[i * 24..(i + 1) * 24], &a, &mut b);
            assert_eq!(hex(&b), *l2, "L2-HASH of iteration {}", i + 1);
            let c = l3_hash(
                &u.l3k1[i * 64..(i + 1) * 64],
                &u.l3k2[i * 4..(i + 1) * 4],
                &b,
            );
            assert_eq!(hex(&c), *l3, "L3-HASH of iteration {}", i + 1);
        }
        assert_eq!(hex(&u.uhash(&message)[..8]), "05F86309DF9AD858");
        assert_eq!(hex(&u.pdf_pad(NONCE).unwrap()[..8]), "D13745D4304F1842");
    }

    /// Reference reductions: `reduce64`, `mac128` and `reduce36` against plain arithmetic on values small enough for
    /// `u128` (for 64 and 36) and against the identity `mac128(k, y, add) == (k * y + add) mod p` checked through
    /// a second route: the product reduced limb by limb with `u128` remainders.
    #[test]
    fn modular_arithmetic_agrees_with_plain_arithmetic() {
        let mut s = 0x1234_5678_9abc_def0u64;
        let mut next = move || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s
        };
        for _ in 0..2000 {
            let x = next();
            assert_eq!(reduce36(x), x % P36);
            let k = next() & MASK_64;
            let y = next() % P64;
            let add = next();
            let want = ((u128::from(k) * u128::from(y) + u128::from(add)) % u128::from(P64)) as u64;
            assert_eq!(mac64(k, y, add), want);
        }
        // 128-bit: (k * y + add) mod p by double-and-add on u128 values below p (every sum stays under 2^129, so the
        // reduction after each step uses a wide-enough compare)
        let addmod = |a: u128, b: u128| {
            let (s, c) = a.overflowing_add(b);
            if c || s >= P128 {
                s.wrapping_sub(P128)
            } else {
                s
            }
        };
        for _ in 0..300 {
            let k = (u128::from(next()) << 64 | u128::from(next())) & MASK_128;
            let y = (u128::from(next()) << 64 | u128::from(next())) % P128;
            let add = u128::from(next()) << 64 | u128::from(next());
            let mut acc = 0u128;
            let mut base = y;
            for bit in 0..128 {
                if (k >> bit) & 1 == 1 {
                    acc = addmod(acc, base);
                }
                base = addmod(base, base);
            }
            let want = addmod(acc, add % P128);
            assert_eq!(mac128(k, y, add % P128), want);
        }
        // the extremes
        assert_eq!(mac128(MASK_128, P128 - 1, u128::MAX % P128), {
            let mut acc = 0u128;
            let mut base = P128 - 1;
            for bit in 0..128 {
                if (MASK_128 >> bit) & 1 == 1 {
                    acc = addmod(acc, base);
                }
                base = addmod(base, base);
            }
            addmod(acc, u128::MAX % P128)
        });
    }

    /// `a * b mod p` for `p = 2^128 - 159` by double-and-add on values below `p`.
    fn ref_mulmod128(a: u128, b: u128) -> u128 {
        let addmod = |a: u128, b: u128| {
            let (s, c) = a.overflowing_add(b);
            if c || s >= P128 {
                s.wrapping_sub(P128)
            } else {
                s
            }
        };
        let (mut acc, mut base) = (0u128, a % P128);
        for bit in 0..128 {
            if (b >> bit) & 1 == 1 {
                acc = addmod(acc, base);
            }
            base = addmod(base, base);
        }
        acc
    }

    /// A transcription of `POLY` (section 5.3.1) with `%` and the double-and-add product, for the words at and above
    /// `maxwordrange` that no message of the RFC's vectors reaches: the marker `p - 1` and then `m - offset`.
    #[test]
    fn poly_matches_a_transcription_at_the_word_range_boundary() {
        let mut s = 0x0fed_cba9_8765_4321u64;
        let mut next = move || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s
        };
        // 64-bit: maxwordrange = 2^64 - 2^32, offset = 2^64 - p
        let max64 = (1u128 << 64) - (1u128 << 32);
        let p64 = u128::from(P64);
        let off64 = (1u128 << 64) - p64;
        let edge64 = [
            0,
            1,
            u64::MAX,
            u64::MAX - 0xffff_ffff,
            u64::MAX - 0x1_0000_0000,
            u64::MAX - 0xffff_fffe,
            u64::MAX - 58,
            u64::MAX - 59,
        ];
        for round in 0..40 {
            let words: Vec<u64> = (0..6)
                .map(|i| {
                    if (round + i) % 3 == 0 {
                        edge64[(round + i) % edge64.len()]
                    } else {
                        next() | (u64::MAX << 33)
                    }
                })
                .collect();
            let k = u128::from(next() & MASK_64);
            let mut y = 1u128;
            for &m in &words {
                let m = u128::from(m);
                if m >= max64 {
                    y = (k * y + (p64 - 1)) % p64;
                    y = (k * y + (m - off64)) % p64;
                } else {
                    y = (k * y + m) % p64;
                }
            }
            assert_eq!(u128::from(poly64(k as u64, &words)), y, "{words:x?}");
        }
        // 128-bit: maxwordrange = 2^128 - 2^96, offset = 2^128 - p = 159
        let max128 = u128::MAX - ((1u128 << 96) - 1);
        let edge128 = [
            0u128,
            1,
            u128::MAX,
            max128,
            max128 - 1,
            max128 + 1,
            P128,
            P128 - 1,
            P128 + 1,
        ];
        for round in 0..40 {
            let mut words = Vec::new();
            let mut model = Vec::new();
            for i in 0..4 {
                let m = if (round + i) % 2 == 0 {
                    edge128[(round + i) % edge128.len()]
                } else {
                    u128::from(next()) << 64 | u128::from(next())
                };
                words.push((m >> 64) as u64);
                words.push(m as u64);
                model.push(m);
            }
            let k = (u128::from(next()) << 64 | u128::from(next())) & MASK_128;
            let mut y = 1u128;
            for &m in &model {
                let addmod = |a: u128, b: u128| {
                    let (s, c) = a.overflowing_add(b);
                    if c || s >= P128 {
                        s.wrapping_sub(P128)
                    } else {
                        s
                    }
                };
                if m >= max128 {
                    y = addmod(ref_mulmod128(k, y), P128 - 1);
                    y = addmod(ref_mulmod128(k, y), m.wrapping_sub(159));
                } else {
                    y = addmod(ref_mulmod128(k, y), m % P128);
                }
            }
            assert_eq!(poly128(k, &words), y, "{words:x?}");
        }
    }

    /// `L2-HASH` over every tail length past `2^17` octets of L1 output, odd and even in 64-bit words, against a
    /// transcription over bytes (`M_2 = zeropad(tail || 0x80, 16)` behind `uint2str(y, 16)`).
    #[test]
    fn l2_matches_a_byte_transcription_for_every_tail_length() {
        let key: Vec<u8> = (0..24u8)
            .map(|i| i.wrapping_mul(37).wrapping_add(11))
            .collect();
        let mut s = 0x2468_ace0_1357_9bdfu64;
        let mut next = move || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s
        };
        for tail in 1..7usize {
            let n = POLY64_WORDS + tail;
            let a: Vec<u64> = (0..n).map(|_| next()).collect();
            let mut got = [0u8; 16];
            l2_hash(&key, &a, &mut got);
            // the transcription: poly64 by `%`, then poly128 by the byte string
            let k64 = u128::from(u64::from_be_bytes(key[..8].try_into().unwrap()) & MASK_64);
            let p64 = u128::from(P64);
            let mut y = 1u128;
            for &m in &a[..POLY64_WORDS] {
                let m = u128::from(m);
                y = (k64 * y + m) % p64; // random words are below maxwordrange with overwhelming probability
            }
            let mut bytes = Vec::new();
            bytes.extend_from_slice(&y.to_be_bytes());
            for &w in &a[POLY64_WORDS..] {
                bytes.extend_from_slice(&w.to_be_bytes());
            }
            bytes.push(0x80);
            while bytes.len() % 16 != 0 {
                bytes.push(0);
            }
            let hi = u64::from_be_bytes(key[8..16].try_into().unwrap()) & (MASK_128 >> 64) as u64;
            let lo = u64::from_be_bytes(key[16..24].try_into().unwrap()) & MASK_128 as u64;
            let k = u128::from(hi) << 64 | u128::from(lo);
            let mut z = 1u128;
            for block in bytes.chunks_exact(16) {
                let m = u128::from_be_bytes(block.try_into().unwrap());
                let (s, c) = ref_mulmod128(k, z).overflowing_add(m % P128);
                z = if c || s >= P128 {
                    s.wrapping_sub(P128)
                } else {
                    s
                };
            }
            assert_eq!(u128::from_be_bytes(got), z, "tail of {tail} words");
        }
    }

    /// A key holds four buffers of derived keys (the PDF key is an `Aes`), a computation wipes the NH words, a
    /// padded last chunk, the layer outputs and the pad.
    #[test]
    fn the_derived_keys_and_the_intermediates_are_wiped() {
        let before = ct::observe::nonzero_drops();
        let u = Umac::new(KEY, 8).unwrap();
        let derived = ct::observe::nonzero_drops() - before;
        assert!(
            derived >= 5,
            "the KDF block, the PDF key and the working buffers: {derived}"
        );
        let before_tag = ct::observe::nonzero_drops();
        let _ = u.tag(NONCE, b"abc").unwrap();
        // pad (2 guards: block, pad), uhash out, per iteration: A words, B, padded chunk: 2 iterations
        assert_eq!(
            ct::observe::nonzero_drops() - before_tag,
            2 + 1 + 2 * 3 - 1 + 1
        );
        let before_drop = ct::observe::nonzero_drops();
        drop(u);
        // the four derived-key buffers (the AES schedule wipes itself without a guard count)
        assert_eq!(ct::observe::nonzero_drops() - before_drop, 4);
    }
}
