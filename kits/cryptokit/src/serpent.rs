//! Serpent (Anderson, Biham, Knudsen; an AES finalist): the 128-bit block cipher of 32 rounds with a key of 128, 192 or
//! 256 bits. In `default` and `full`: it is a published cipher, not a broken one, and `serpent128-cbc` and its kin are
//! still offered by SSH servers (RFC 4253 section 6.3, RFC 4344 section 4). The type implements [`BlockCipher`] with
//! 16-octet blocks. A deployment's refusal is `Alg::Serpent` of [`crate::policy`].
//!
//! # What was read
//!
//! RFC 4253 only says "as described in the Serpent AES submission", and **the cipher is in no served source**. The S-boxes
//! (eight 4-bit permutations), the linear transformation, the key schedule (`phi = 0x9e3779b9`, the pre-key recurrence, the
//! padding of a short key with a single 1 bit) and the round structure are the author's knowledge of the AES submission,
//! in its bitslice form. They are held to oracle data: GNU Nettle 3.x (`libnettle`, driven through `ctypes`), which
//! implements the same byte order, for every key length from 16 to 32 octets, in ECB, CBC and SDCTR
//! (`tests/data/ssh_ciphers.tsv`, made by `tests/data/ssh_ciphers_oracle.py`). One implementation is the evidence, and it
//! is not a published vector: a transcription error in an S-box entry would show in the oracle rows (each of the 128
//! entries is reached), a convention error in the byte order would show in every row.
//!
//! **Byte order.** The block and the key are read as little-endian 32-bit words in memory order, the form of the
//! submission's reference code and of Nettle and libgcrypt. (The test vectors printed in the submission are the byte
//! reversal of that form; this module does not reverse.)
//!
//! # Constant time
//!
//! The S-boxes are evaluated bitsliced as the sum of the minterms of their truth table over four 32-bit words (32 boxes at
//! a time); nothing is indexed by the data or the key. See `docs/notes/constant-time.md`.
//!
//! # FIPS mode
//!
//! Serpent is not approved: in the `fips-mode` feature [`Serpent::new`] returns [`Error::Fips`].

#![allow(
    clippy::many_single_char_names,
    clippy::cast_possible_truncation,
    clippy::similar_names,
    reason = "the specification's own names (x0..x3, w, k) and 32-bit word splits"
)]

use crate::{blockcipher::BlockCipher, ct, error::Error};
use alloc::boxed::Box;

/// The block length in octets.
pub const BLOCK_LEN: usize = 16;
/// The shortest key, in octets (128 bits).
pub const MIN_KEY_LEN: usize = 16;
/// The longest key, in octets (256 bits).
pub const MAX_KEY_LEN: usize = 32;

#[cfg(feature = "fips-mode")]
const NOT_APPROVED: &str = "FIPS mode: Serpent is not an approved algorithm (SP 800-131A Rev. 2)";

/// The golden-ratio constant of the key schedule.
const PHI: u32 = 0x9e37_79b9;

/// The eight S-boxes of the specification as 4-bit permutations.
const SBOX: [[u8; 16]; 8] = [
    [3, 8, 15, 1, 10, 6, 5, 11, 14, 13, 4, 2, 7, 0, 9, 12],
    [15, 12, 2, 7, 9, 0, 5, 10, 1, 11, 14, 8, 6, 13, 3, 4],
    [8, 6, 7, 9, 3, 12, 10, 15, 13, 1, 14, 4, 0, 11, 5, 2],
    [0, 15, 11, 8, 12, 9, 6, 3, 13, 1, 2, 4, 10, 7, 5, 14],
    [1, 15, 8, 3, 12, 0, 11, 6, 2, 5, 4, 10, 9, 14, 7, 13],
    [15, 5, 2, 11, 4, 10, 9, 12, 0, 3, 14, 8, 13, 6, 7, 1],
    [7, 2, 12, 5, 8, 4, 6, 11, 14, 9, 1, 15, 13, 3, 10, 0],
    [1, 13, 15, 0, 14, 8, 2, 11, 7, 4, 12, 10, 9, 3, 5, 6],
];

/// The inverse of [`SBOX`] entry `b`, computed at the call (public data).
const fn inverse(b: usize) -> [u8; 16] {
    let mut inv = [0u8; 16];
    let mut i = 0;
    while i < 16 {
        inv[SBOX[b][i] as usize] = i as u8;
        i += 1;
    }
    inv
}

const INV_SBOX: [[u8; 16]; 8] = [
    inverse(0),
    inverse(1),
    inverse(2),
    inverse(3),
    inverse(4),
    inverse(5),
    inverse(6),
    inverse(7),
];

/// Applies a 4-bit box to 32 lanes at once: lane `j` is bit `j` of each of `x`, bit 0 of the nibble in `x[0]`. Each output
/// word is the OR of the minterms (the lanes whose input nibble is `v`) of the values `v` whose image has that bit.
fn apply_box(table: &[u8; 16], x: [u32; 4]) -> [u32; 4] {
    let mut out = [0u32; 4];
    for v in 0u8..16 {
        let mut m = !0u32;
        for (bit, w) in x.iter().enumerate() {
            m &= if (v >> bit) & 1 == 1 { *w } else { !*w };
        }
        let image = table[usize::from(v)];
        for (bit, o) in out.iter_mut().enumerate() {
            // `v` and `image` are public constants, so this branch is on the table, not on data
            if (image >> bit) & 1 == 1 {
                *o |= m;
            }
        }
    }
    out
}

/// The linear transformation of a round.
fn lt(x: [u32; 4]) -> [u32; 4] {
    let [mut x0, mut x1, mut x2, mut x3] = x;
    x0 = x0.rotate_left(13);
    x2 = x2.rotate_left(3);
    x1 ^= x0 ^ x2;
    x3 ^= x2 ^ (x0 << 3);
    x1 = x1.rotate_left(1);
    x3 = x3.rotate_left(7);
    x0 ^= x1 ^ x3;
    x2 ^= x3 ^ (x1 << 7);
    x0 = x0.rotate_left(5);
    x2 = x2.rotate_left(22);
    [x0, x1, x2, x3]
}

/// The inverse of [`lt`].
fn lt_inv(x: [u32; 4]) -> [u32; 4] {
    let [mut x0, mut x1, mut x2, mut x3] = x;
    x2 = x2.rotate_right(22);
    x0 = x0.rotate_right(5);
    x2 ^= x3 ^ (x1 << 7);
    x0 ^= x1 ^ x3;
    x3 = x3.rotate_right(7);
    x1 = x1.rotate_right(1);
    x3 ^= x2 ^ (x0 << 3);
    x1 ^= x0 ^ x2;
    x2 = x2.rotate_right(3);
    x0 = x0.rotate_right(13);
    [x0, x1, x2, x3]
}

/// Serpent with a key set: the 33 round keys of four words, boxed and wiped on drop.
pub struct Serpent {
    k: ct::Secret<Box<[u32; 132]>>,
}

impl core::fmt::Debug for Serpent {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Serpent{ key: <redacted> }")
    }
}

impl Serpent {
    /// Sets the key: 16 to 32 octets (128 to 256 bits; a key shorter than 256 bits is extended by a single 1 bit and zeros).
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] unless `key` is 16 to 32 octets; [`Error::Fips`] in the FIPS mode.
    pub fn new(key: &[u8]) -> Result<Self, Error> {
        #[cfg(feature = "fips-mode")]
        crate::fips::restrict(false, NOT_APPROVED)?;
        if !(MIN_KEY_LEN..=MAX_KEY_LEN).contains(&key.len()) {
            return Err(Error::Invalid("Serpent key length"));
        }
        let mut padded = ct::Secret::new([0u8; 32]);
        padded[..key.len()].copy_from_slice(key);
        if key.len() < 32 {
            padded[key.len()] = 1;
        }
        // w[0..8] are w_{-8}..w_{-1}; the 132 pre-keys follow
        let mut w = ct::Secret::new(Box::new([0u32; 140]));
        for (x, c) in w.iter_mut().zip(padded.chunks_exact(4)) {
            *x = u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
        }
        for i in 0..132usize {
            let v = w[i] ^ w[i + 3] ^ w[i + 5] ^ w[i + 7] ^ PHI ^ (i as u32);
            w[i + 8] = v.rotate_left(11);
        }
        let mut k = ct::Secret::new(Box::new([0u32; 132]));
        for i in 0..33 {
            let b = (3usize.wrapping_add(8) - (i % 8)) % 8; // (3 - i) mod 8
            let r = apply_box(
                &SBOX[b],
                [
                    w[8 + 4 * i],
                    w[8 + 4 * i + 1],
                    w[8 + 4 * i + 2],
                    w[8 + 4 * i + 3],
                ],
            );
            k[4 * i..4 * i + 4].copy_from_slice(&r);
        }
        Ok(Self { k })
    }

    /// [`Serpent::new`] after the rules of `policy`: the algorithm must be allowed (`Alg::Serpent`).
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] for a refusal; otherwise as [`Serpent::new`].
    pub fn new_under_policy(key: &[u8], policy: &crate::policy::Policy) -> Result<Self, Error> {
        policy.check_alg(crate::policy::Alg::Serpent)?;
        Self::new(key)
    }

    fn round_key(&self, i: usize) -> [u32; 4] {
        [
            self.k[4 * i],
            self.k[4 * i + 1],
            self.k[4 * i + 2],
            self.k[4 * i + 3],
        ]
    }

    fn crypt(&self, block: &mut [u8; 16], decrypt: bool) {
        let mut x = ct::Secret::new([0u32; 4]);
        for (w, c) in x.iter_mut().zip(block.chunks_exact(4)) {
            *w = u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
        }
        let xor = |x: &mut [u32; 4], k: [u32; 4]| {
            for (a, b) in x.iter_mut().zip(k) {
                *a ^= b;
            }
        };
        if decrypt {
            xor(&mut x, self.round_key(32));
            for i in (0..32).rev() {
                if i < 31 {
                    *x = lt_inv(*x);
                }
                *x = apply_box(&INV_SBOX[i % 8], *x);
                xor(&mut x, self.round_key(i));
            }
        } else {
            for i in 0..32 {
                xor(&mut x, self.round_key(i));
                *x = apply_box(&SBOX[i % 8], *x);
                if i < 31 {
                    *x = lt(*x);
                }
            }
            xor(&mut x, self.round_key(32));
        }
        for (c, w) in block.chunks_exact_mut(4).zip(x.iter()) {
            c.copy_from_slice(&w.to_le_bytes());
        }
    }
}

impl BlockCipher for Serpent {
    const BLOCK_LEN: usize = BLOCK_LEN;
    type Block = [u8; 16];

    fn encrypt_blocks(&self, blocks: &mut [[u8; 16]]) {
        #[cfg(feature = "fips-mode")]
        crate::fips::forbid(NOT_APPROVED);
        for b in blocks {
            self.crypt(b, false);
        }
    }

    fn decrypt_blocks(&self, blocks: &mut [[u8; 16]]) {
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
        let c = Serpent::new(&[0x42; 16]).unwrap();
        let before = ct::observe::nonzero_drops();
        drop(c);
        assert_eq!(ct::observe::nonzero_drops() - before, 1);
    }
}
