//! IDEA (Lai and Massey, 1991): the 64-bit block cipher with a 128-bit key, **legacy**: in `full`, never in `default`.
//!
//! It is the `idea-cbc` and `idea-ctr` of SSH (RFC 4253 section 6.3, RFC 4344 section 4), and the IDEA of OpenPGP and
//! S/MIME (RFC 3058). The type implements [`BlockCipher`] with 8-octet blocks. A deployment's refusal is `Alg::Idea` of
//! [`crate::policy`].
//!
//! # What was read
//!
//! The algorithm is in no served source (RFC 3058 only names the algorithm for CMS; SSH cites Schneier). It has no tables:
//! eight rounds of multiplication modulo 2^16 + 1 (0 standing for 2^16), addition modulo 2^16 and XOR on 16-bit words, a
//! half round of output keys, and the key schedule that takes the 128-bit key as eight words and rotates it 25 bits to
//! the left for each further eight. The decryption keys are the multiplicative and additive inverses of the encryption
//! keys in the reverse order. All of it is the author's knowledge of the cipher, held to oracle data (OpenSSL 3.5.6's
//! `IDEA` in the legacy provider, ECB, CBC and SDCTR, `tests/data/ssh_ciphers.tsv`, made by
//! `tests/data/ssh_ciphers_oracle.py`); there is no published vector in a served document.
//!
//! # Constant time
//!
//! There is no table. The multiplication is branch-free (the zero-means-65536 rule is a mask), and the inverse of a key
//! word is the exponentiation `x^65535` by a fixed exponent with the same multiplication. See
//! `docs/notes/constant-time.md`.
//!
//! # FIPS mode
//!
//! IDEA is not approved: in the `fips-mode` feature [`Idea::new`] returns [`Error::Fips`].

#![allow(
    clippy::many_single_char_names,
    clippy::cast_possible_truncation,
    clippy::doc_markdown,
    reason = "the specification's own names (x1..x4, k, t) and 16-bit word splits; cipher names are prose"
)]

use crate::{blockcipher::BlockCipher, ct, error::Error};
use alloc::boxed::Box;

/// The block length in octets.
pub const BLOCK_LEN: usize = 8;
/// The key length in octets.
pub const KEY_LEN: usize = 16;

#[cfg(feature = "fips-mode")]
const NOT_APPROVED: &str = "FIPS mode: IDEA is not an approved algorithm (SP 800-131A Rev. 2)";

/// IDEA with a key set: 52 encryption and 52 decryption subkeys (16 bits each, held in words), boxed and wiped on drop.
pub struct Idea {
    k: ct::Secret<Box<[u32; 104]>>,
}

impl core::fmt::Debug for Idea {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Idea{ key: <redacted> }")
    }
}

/// Multiplication modulo 2^16 + 1 with 0 standing for 2^16, without a branch.
#[inline]
fn mul(a: u32, b: u32) -> u32 {
    // 0 becomes 0x10000: for a == 0 the subtraction borrows into bit 16 and the shifted bit is 1
    let a = a | (((a.wrapping_sub(1) >> 16) & 1) << 16);
    let b = b | (((b.wrapping_sub(1) >> 16) & 1) << 16);
    let p = u64::from(a) * u64::from(b);
    let lo = (p & 0xffff) as u32;
    let hi = (p >> 16) as u32;
    // 2^16 = -1 (mod 2^16 + 1), so p = lo - hi; add the modulus back when that is negative
    let d = lo.wrapping_sub(hi);
    let neg = 0u32.wrapping_sub(d >> 31);
    d.wrapping_add(0x1_0001 & neg) & 0xffff
}

/// The multiplicative inverse modulo 2^16 + 1: `x^65535`, by 15 squarings and 15 multiplications.
fn inv(x: u32) -> u32 {
    let mut r = x;
    for _ in 0..15 {
        r = mul(mul(r, r), x);
    }
    r
}

#[inline]
fn neg(x: u32) -> u32 {
    0u32.wrapping_sub(x) & 0xffff
}

impl Idea {
    /// Sets the key: 16 octets.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] unless `key` is 16 octets; [`Error::Fips`] in the FIPS mode.
    pub fn new(key: &[u8]) -> Result<Self, Error> {
        #[cfg(feature = "fips-mode")]
        crate::fips::restrict(false, NOT_APPROVED)?;
        if key.len() != KEY_LEN {
            return Err(Error::Invalid("IDEA key length"));
        }
        let mut kw = ct::Secret::new([0u8; 16]);
        kw.copy_from_slice(key);
        let mut k = ct::Secret::new(Box::new([0u32; 104]));
        // encryption subkeys: eight words of the key, then the key rotated 25 bits left for each further eight
        let mut reg = ct::Secret::new([0u32; 8]);
        for (w, c) in reg.iter_mut().zip(kw.chunks_exact(2)) {
            *w = u32::from(u16::from_be_bytes([c[0], c[1]]));
        }
        let mut i = 0;
        while i < 52 {
            for j in 0..8 {
                if i + j < 52 {
                    k[i + j] = reg[j];
                }
            }
            i += 8;
            // rotate the 128-bit register left by 25: the new word j is (old[(j+1) mod 8] << 9 | old[(j+2) mod 8] >> 7)
            let old = *reg;
            for j in 0..8 {
                reg[j] = ((old[(j + 1) % 8] << 9) | (old[(j + 2) % 8] >> 7)) & 0xffff;
            }
        }
        // decryption subkeys
        for r in 0..9 {
            let e = 6 * (8 - r);
            let d = 6 * r;
            k[52 + d] = inv(k[e]);
            k[52 + d + 3] = inv(k[e + 3]);
            if r == 0 || r == 8 {
                k[52 + d + 1] = neg(k[e + 1]);
                k[52 + d + 2] = neg(k[e + 2]);
            } else {
                k[52 + d + 1] = neg(k[e + 2]);
                k[52 + d + 2] = neg(k[e + 1]);
            }
            if r < 8 {
                k[52 + d + 4] = k[e - 2];
                k[52 + d + 5] = k[e - 1];
            }
        }
        Ok(Self { k })
    }

    /// [`Idea::new`] after the rules of `policy`: the algorithm must be allowed (`Alg::Idea`).
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] for a refusal; otherwise as [`Idea::new`].
    pub fn new_under_policy(key: &[u8], policy: &crate::policy::Policy) -> Result<Self, Error> {
        policy.check_alg(crate::policy::Alg::Idea)?;
        Self::new(key)
    }

    fn crypt(&self, block: &mut [u8; 8], decrypt: bool) {
        let k = &self.k[if decrypt { 52..104 } else { 0..52 }];
        let mut x1 = u32::from(u16::from_be_bytes([block[0], block[1]]));
        let mut x2 = u32::from(u16::from_be_bytes([block[2], block[3]]));
        let mut x3 = u32::from(u16::from_be_bytes([block[4], block[5]]));
        let mut x4 = u32::from(u16::from_be_bytes([block[6], block[7]]));
        for r in 0..8 {
            let s = &k[6 * r..6 * r + 6];
            x1 = mul(x1, s[0]);
            x2 = x2.wrapping_add(s[1]) & 0xffff;
            x3 = x3.wrapping_add(s[2]) & 0xffff;
            x4 = mul(x4, s[3]);
            let t0 = mul(x1 ^ x3, s[4]);
            let t1 = mul(((x2 ^ x4).wrapping_add(t0)) & 0xffff, s[5]);
            let t2 = t0.wrapping_add(t1) & 0xffff;
            x1 ^= t1;
            x4 ^= t2;
            let a = x2 ^ t2;
            x2 = x3 ^ t1;
            x3 = a;
        }
        // output transformation; the last round's swap is undone
        let o1 = mul(x1, k[48]);
        let o2 = x3.wrapping_add(k[49]) & 0xffff;
        let o3 = x2.wrapping_add(k[50]) & 0xffff;
        let o4 = mul(x4, k[51]);
        block[0..2].copy_from_slice(&(o1 as u16).to_be_bytes());
        block[2..4].copy_from_slice(&(o2 as u16).to_be_bytes());
        block[4..6].copy_from_slice(&(o3 as u16).to_be_bytes());
        block[6..8].copy_from_slice(&(o4 as u16).to_be_bytes());
    }
}

impl BlockCipher for Idea {
    const BLOCK_LEN: usize = BLOCK_LEN;
    type Block = [u8; 8];

    fn encrypt_blocks(&self, blocks: &mut [[u8; 8]]) {
        #[cfg(feature = "fips-mode")]
        crate::fips::forbid(NOT_APPROVED);
        for b in blocks {
            self.crypt(b, false);
        }
    }

    fn decrypt_blocks(&self, blocks: &mut [[u8; 8]]) {
        #[cfg(feature = "fips-mode")]
        crate::fips::forbid(NOT_APPROVED);
        for b in blocks {
            self.crypt(b, true);
        }
    }

    fn mode_gate(&self, decrypt: bool) -> Result<(), Error> {
        let _ = decrypt;
        #[cfg(feature = "fips-mode")]
        crate::fips::restrict(false, NOT_APPROVED)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Dropping the cipher wipes its key schedule: 1 guard(s) holding a non-zero schedule are dropped.
    #[test]
    fn the_key_schedule_is_wiped_on_drop() {
        let c = Idea::new(&[0x42; 16]).unwrap();
        let before = ct::observe::nonzero_drops();
        drop(c);
        assert_eq!(ct::observe::nonzero_drops() - before, 1);
    }
}
