//! DES and Triple DES (the Data Encryption Algorithm of FIPS 46-3 and the TDEA of SP 800-67 Rev. 2), **legacy**.
//!
//! DES has a 56-bit key and Triple DES a 64-bit block: they are here because protocols still use them (Kerberos
//! `des3-cbc-sha1-kd` of RFC 3961, the `3des-cbc` of SSH, IKE and ESP, RDP's FIPS mode, NTLM's DES, PKCS #12, CMS). The
//! owner rule is that the crate implements what protocols use and a policy refuses; so this module is in `full` and
//! never in `default` (AGENTS.md invariant 9). Nothing here checks key parity (the low bit of each key octet is ignored,
//! as FIPS 46-3 appendix 1 allows), key strength (weak and semi-weak keys, SP 800-67r2 section 3.3.2), whether the three
//! keys of a bundle differ (section 3.1), or the `2^20`-block limit of section 3.4: those are a caller's or a policy's.
//!
//! # FIPS mode
//!
//! Both ciphers are refused in the `fips-mode` feature, when the key is made and when the block functions run. SP 800-67
//! Rev. 2 is withdrawn, SP 800-131A Rev. 2 (section 2, Table 1) disallows two-key TDEA encryption, disallows three-key TDEA
//! encryption after 2023 and allows only the decryption of old data "for legacy use", and single DES is not approved at
//! all. This crate has no self-test for DES and offers no decrypt-only key, so it refuses all of it
//! (`docs/notes/fips-selftests.md`).
//!
//! # How the cipher is computed, and why it is constant time
//!
//! The S-boxes of DES are 64-entry tables, and a table indexed by key-dependent data is the textbook cache-timing leak.
//! There is none here. The cipher is *bitsliced*: up to 64 blocks are held as 64 `u64` planes, plane `i` carrying bit
//! `i + 1` (FIPS 46-3 numbers bits from the left, from 1) of every block, lane `j` being block `j`. On planes the
//! permutations IP, E, P and IP-1 are re-indexing by public tables and cost nothing, the key mixing is an XOR with a
//! mask built from a key bit, and each S-box is evaluated as the multiplexer tree of its truth table: for each of the four
//! output bits a 64-entry table of all-zero or all-one constants is folded by the six input planes, one variable at a
//! time, with `lo ^ (sel & (lo ^ hi))`. No memory address, branch or loop count depends on a key or a data bit: the
//! tables are indexed by public loop counters only. The key schedule is permutations and rotations of the key bits by
//! public indices. One block costs as much as sixty-four (about 100 000 word operations for one DES), so the single-block
//! and CBC-encryption paths are slow (some 50 microseconds per Triple DES block) and the batch paths (ECB, CTR, CBC
//! decryption, CMAC's final block excepted) are fast. Whether the compiler keeps the constant-time shape cannot be
//! guaranteed from safe Rust.

use crate::{blockcipher::BlockCipher, ct, error::Error};
use alloc::boxed::Box;

/// The DES and TDEA block length in octets.
pub const BLOCK_LEN: usize = 8;

/// The key length of DES in octets, parity bits included (FIPS 46-3: a 64-bit key of which 56 bits are used).
pub const KEY_LEN: usize = 8;

/// Blocks computed per bitsliced pass.
const LANES: usize = 64;

/// One bit position of the planes per bit of a block: plane `i` is bit `i + 1` of the block.
type Planes = [u64; 64];

// -------------------------------------------------------------------------------------------- tables
// All tables are FIPS 46-3 (appendix 1 and the body), entered with the bit numbers the standard gives (from 1, the
// leftmost bit being bit 1). The unit tests prove that IP-1 inverts IP, that every row of every S-box is a
// permutation of 0 to 15 (which is how the S-boxes, whose layout is damaged in the text served by `primarysource`, were
// reassembled), and the published examples.

/// The initial permutation IP.
const IP: [u8; 64] = [
    58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4, 62, 54, 46, 38, 30, 22, 14, 6,
    64, 56, 48, 40, 32, 24, 16, 8, 57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3, 61,
    53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7,
];

/// The inverse of the initial permutation, IP-1.
const FP: [u8; 64] = [
    40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31, 38, 6, 46, 14, 54, 22, 62, 30,
    37, 5, 45, 13, 53, 21, 61, 29, 36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27,
    34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9, 49, 17, 57, 25,
];

/// The bit-selection table E: 32 bits to 48.
const E: [u8; 48] = [
    32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9, 8, 9, 10, 11, 12, 13, 12, 13, 14, 15, 16, 17, 16, 17, 18,
    19, 20, 21, 20, 21, 22, 23, 24, 25, 24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1,
];

/// The permutation P of the cipher function.
const P: [u8; 32] = [
    16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10, 2, 8, 24, 14, 32, 27, 3, 9, 19,
    13, 30, 6, 22, 11, 4, 25,
];

/// Permuted choice 1: 64 key bits to the 56 of `C` and `D`.
const PC1: [u8; 56] = [
    57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18, 10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60,
    52, 44, 36, 63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22, 14, 6, 61, 53, 45, 37, 29,
    21, 13, 5, 28, 20, 12, 4,
];

/// Permuted choice 2: the 56 bits of `C` and `D` to a 48-bit round key.
const PC2: [u8; 48] = [
    14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2, 41, 52,
    31, 37, 47, 55, 30, 40, 51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32,
];

/// The left shifts of `C` and `D` before each round key.
const SHIFTS: [u8; 16] = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1];

/// The selection functions S1 to S8: `[box][row][column]`, row from the first and last input bit, column from the
/// middle four.
const S: [[[u8; 16]; 4]; 8] = [
    [
        [14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7],
        [0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8],
        [4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0],
        [15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13],
    ],
    [
        [15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10],
        [3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5],
        [0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15],
        [13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9],
    ],
    [
        [10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8],
        [13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1],
        [13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7],
        [1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12],
    ],
    [
        [7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15],
        [13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9],
        [10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4],
        [3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14],
    ],
    [
        [2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9],
        [14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6],
        [4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14],
        [11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3],
    ],
    [
        [12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11],
        [10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8],
        [9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6],
        [4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13],
    ],
    [
        [4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1],
        [13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6],
        [1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2],
        [6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12],
    ],
    [
        [13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7],
        [1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2],
        [7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8],
        [2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11],
    ],
];

/// The truth table of each output bit of each S-box over the six input bits, as masks: `SBOX_MASKS[box][bit][index]`
/// is all ones when output bit `bit` (0 the first, most significant) of `S[box]` is 1 for the input whose six bits
/// `b1 b2 b3 b4 b5 b6`, `b1` first, are the number `index`, and zero otherwise (FIPS 46-3: the row is `b1 b6`, the column
/// `b2 b3 b4 b5`).
const SBOX_MASKS: [[[u64; 64]; 4]; 8] = {
    let mut t = [[[0u64; 64]; 4]; 8];
    let mut s = 0;
    while s < 8 {
        let mut index = 0;
        while index < 64 {
            let row = ((index >> 4) & 2) | (index & 1);
            let col = (index >> 1) & 15;
            let value = S[s][row][col];
            let mut bit = 0;
            while bit < 4 {
                t[s][bit][index] = 0u64.wrapping_sub(((value >> (3 - bit)) & 1) as u64);
                bit += 1;
            }
            index += 1;
        }
        s += 1;
    }
    t
};

// ------------------------------------------------------------------------------------------ the cipher

/// `lo` when `sel` is 0 and `hi` when it is 1, lane by lane.
#[inline]
const fn mux(sel: u64, hi: u64, lo: u64) -> u64 {
    lo ^ (sel & (lo ^ hi))
}

/// One S-box on the planes: six input planes to four output planes.
fn sbox(s: usize, b: &[u64]) -> [u64; 4] {
    let mut out = [0u64; 4];
    for (bit, o) in out.iter_mut().enumerate() {
        let mut v = SBOX_MASKS[s][bit];
        let mut n = 64;
        // fold the truth table on `b6` (the lowest index bit), then `b5`, and so on up to `b1`
        for sel in b[..6].iter().rev() {
            for k in 0..n / 2 {
                v[k] = mux(*sel, v[2 * k + 1], v[2 * k]);
            }
            n /= 2;
        }
        *o = v[0];
    }
    out
}

/// A round key bit as a mask over the lanes: bit `i` of a 48-bit round key held in the low bits of `k`, first bit highest.
#[inline]
const fn key_mask(k: u64, i: usize) -> u64 {
    0u64.wrapping_sub((k >> (47 - i)) & 1)
}

/// IP, sixteen rounds with `keys` in the order given, and IP-1, on the planes (FIPS 46-3 equations (1) to (7)).
#[allow(
    clippy::many_single_char_names,
    reason = "FIPS 46-3's own names: L, R, K, B, E, P"
)]
fn des_planes(planes: &mut Planes, keys: &[u64; 16], decrypt: bool) {
    let mut x = [0u64; 64];
    for (xi, &src) in x.iter_mut().zip(&IP) {
        *xi = planes[usize::from(src) - 1];
    }
    let (mut l, mut r) = ([0u64; 32], [0u64; 32]);
    l.copy_from_slice(&x[..32]);
    r.copy_from_slice(&x[32..]);
    for round in 0..16 {
        let k = keys[if decrypt { 15 - round } else { round }];
        let mut t = [0u64; 48];
        for (i, (ti, &src)) in t.iter_mut().zip(&E).enumerate() {
            *ti = r[usize::from(src) - 1] ^ key_mask(k, i);
        }
        let mut f = [0u64; 32];
        for s in 0..8 {
            f[4 * s..4 * s + 4].copy_from_slice(&sbox(s, &t[6 * s..6 * s + 6]));
        }
        let mut next = [0u64; 32];
        for ((n, &src), li) in next.iter_mut().zip(&P).zip(&l) {
            *n = li ^ f[usize::from(src) - 1];
        }
        l = r;
        r = next;
        ct::zeroize_u64(&mut t);
        ct::zeroize_u64(&mut f);
        ct::zeroize_u64(&mut next);
    }
    // the preoutput is R16 L16
    x[..32].copy_from_slice(&r);
    x[32..].copy_from_slice(&l);
    for (p, &src) in planes.iter_mut().zip(&FP) {
        *p = x[usize::from(src) - 1];
    }
    ct::zeroize_u64(&mut x);
    ct::zeroize_u64(&mut l);
    ct::zeroize_u64(&mut r);
}

/// Up to 64 blocks to planes: bit `i` of block `j` to bit `j` of plane `i`.
fn pack(blocks: &[[u8; 8]], planes: &mut Planes) {
    *planes = [0; 64];
    for (j, block) in blocks.iter().enumerate() {
        for (i, plane) in planes.iter_mut().enumerate() {
            *plane |= u64::from((block[i / 8] >> (7 - i % 8)) & 1) << j;
        }
    }
}

/// Planes back to up to 64 blocks.
fn unpack(planes: &Planes, blocks: &mut [[u8; 8]]) {
    for (j, block) in blocks.iter_mut().enumerate() {
        *block = [0; 8];
        for (i, plane) in planes.iter().enumerate() {
            block[i / 8] |= (((plane >> j) & 1) as u8) << (7 - i % 8);
        }
    }
}

/// The sixteen round keys of a 64-bit key (FIPS 46-3 appendix 1, "KS"), each in the low 48 bits, first bit highest. Done
/// on key bits held one per octet and moved by public tables only, then wiped.
fn schedule(key: [u8; 8], out: &mut [u64; 16]) {
    let mut bits = [0u8; 64];
    for (i, b) in bits.iter_mut().enumerate() {
        *b = (key[i / 8] >> (7 - i % 8)) & 1;
    }
    let mut cd = [0u8; 56];
    for (c, &src) in cd.iter_mut().zip(&PC1) {
        *c = bits[usize::from(src) - 1];
    }
    for (round, &shift) in SHIFTS.iter().enumerate() {
        let (c, d) = cd.split_at_mut(28);
        c.rotate_left(usize::from(shift));
        d.rotate_left(usize::from(shift));
        let mut k = 0u64;
        for &src in &PC2 {
            k = (k << 1) | u64::from(cd[usize::from(src) - 1]);
        }
        out[round] = k;
    }
    ct::zeroize(&mut bits);
    ct::zeroize(&mut cd);
}

/// DES (FIPS 46-3) with a key set: one 64-bit block under a 64-bit key of which 56 bits count.
pub struct Des {
    /// The sixteen round keys, boxed so that moving a `Des` moves a pointer and leaves no copy of the schedule behind,
    /// and wiped when it drops.
    keys: ct::Secret<Box<[u64; 16]>>,
}

impl core::fmt::Debug for Des {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Des{ key: <redacted> }")
    }
}

#[cfg(feature = "fips-mode")]
const NOT_APPROVED: &str = "FIPS mode: DES and Triple DES are not approved (SP 800-67 Rev. 2 is withdrawn; SP 800-131A Rev. 2 section 2)";

impl Des {
    /// Sets the key from 8 octets. The low bit of each octet (the parity bit of FIPS 46-3) is ignored.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] unless `key` is 8 octets; [`Error::Fips`] in the FIPS mode, which refuses DES.
    pub fn new(key: &[u8]) -> Result<Self, Error> {
        #[cfg(feature = "fips-mode")]
        crate::fips::restrict(false, NOT_APPROVED)?;
        let key: &[u8; 8] = key
            .try_into()
            .map_err(|_| Error::Invalid("DES key length"))?;
        let mut des = Self {
            keys: ct::Secret::new(Box::new([0; 16])),
        };
        schedule(*key, &mut des.keys);
        Ok(des)
    }
}

impl BlockCipher for Des {
    const BLOCK_LEN: usize = BLOCK_LEN;
    type Block = [u8; 8];

    fn encrypt_blocks(&self, blocks: &mut [[u8; 8]]) {
        self.run(blocks, false);
    }

    fn decrypt_blocks(&self, blocks: &mut [[u8; 8]]) {
        self.run(blocks, true);
    }

    fn mode_gate(&self, decrypt: bool) -> Result<(), Error> {
        let _ = decrypt;
        #[cfg(feature = "fips-mode")]
        crate::fips::restrict(false, NOT_APPROVED)?;
        Ok(())
    }
}

impl Des {
    fn run(&self, blocks: &mut [[u8; 8]], decrypt: bool) {
        #[cfg(feature = "fips-mode")]
        crate::fips::forbid(NOT_APPROVED);
        let mut planes = [0u64; 64];
        for group in blocks.chunks_mut(LANES) {
            pack(group, &mut planes);
            des_planes(&mut planes, &self.keys, decrypt);
            unpack(&planes, group);
        }
        ct::zeroize_u64(&mut planes);
    }
}

/// Triple DES (the TDEA of SP 800-67 Rev. 2, ANSI X9.52): `E(K3, D(K2, E(K1, x)))`, with two or three keys.
pub struct TripleDes {
    /// The round keys of `K1`, `K2` and `K3`, boxed as in [`Des`].
    keys: ct::Secret<Box<[[u64; 16]; 3]>>,
}

impl core::fmt::Debug for TripleDes {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("TripleDes{ key: <redacted> }")
    }
}

impl TripleDes {
    /// The key length of three-key Triple DES (`K1 || K2 || K3`) in octets.
    pub const KEY_LEN: usize = 24;

    /// Sets the key: 24 octets `K1 || K2 || K3` (keying option 1, or option 3 when all three are equal, which is single
    /// DES, FIPS 46-3), or 16 octets `K1 || K2` with `K3 = K1` (option 2, two-key TDEA). Parity bits are ignored.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] unless `key` is 16 or 24 octets; [`Error::Fips`] in the FIPS mode, which refuses TDEA.
    pub fn new(key: &[u8]) -> Result<Self, Error> {
        #[cfg(feature = "fips-mode")]
        crate::fips::restrict(false, NOT_APPROVED)?;
        let (k1, k2, k3) = match key.len() {
            16 | 24 => (
                &key[..8],
                &key[8..16],
                if key.len() == 24 {
                    &key[16..]
                } else {
                    &key[..8]
                },
            ),
            _ => return Err(Error::Invalid("Triple DES key length")),
        };
        let mut tdes = Self {
            keys: ct::Secret::new(Box::new([[0; 16]; 3])),
        };
        for (slot, k) in tdes.keys.iter_mut().zip([k1, k2, k3]) {
            let k: &[u8; 8] = k
                .try_into()
                .map_err(|_| Error::Invalid("Triple DES key length"))?;
            schedule(*k, slot);
        }
        Ok(tdes)
    }

    fn run(&self, blocks: &mut [[u8; 8]], decrypt: bool) {
        #[cfg(feature = "fips-mode")]
        crate::fips::forbid(NOT_APPROVED);
        let mut planes = [0u64; 64];
        let [k1, k2, k3] = &**self.keys;
        for group in blocks.chunks_mut(LANES) {
            pack(group, &mut planes);
            // TDEA forward: E(K1), D(K2), E(K3); inverse: D(K3), E(K2), D(K1) (SP 800-67r2 section 3.1)
            if decrypt {
                des_planes(&mut planes, k3, true);
                des_planes(&mut planes, k2, false);
                des_planes(&mut planes, k1, true);
            } else {
                des_planes(&mut planes, k1, false);
                des_planes(&mut planes, k2, true);
                des_planes(&mut planes, k3, false);
            }
            unpack(&planes, group);
        }
        ct::zeroize_u64(&mut planes);
    }
}

impl BlockCipher for TripleDes {
    const BLOCK_LEN: usize = BLOCK_LEN;
    type Block = [u8; 8];

    fn encrypt_blocks(&self, blocks: &mut [[u8; 8]]) {
        self.run(blocks, false);
    }

    fn decrypt_blocks(&self, blocks: &mut [[u8; 8]]) {
        self.run(blocks, true);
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

    fn h8(s: &str) -> [u8; 8] {
        let mut out = [0u8; 8];
        for (i, b) in out.iter_mut().enumerate() {
            *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
        }
        out
    }

    #[test]
    fn ip_and_its_inverse_are_inverse() {
        for i in 0..64 {
            assert_eq!(usize::from(FP[usize::from(IP[i]) - 1]), i + 1);
            assert_eq!(usize::from(IP[usize::from(FP[i]) - 1]), i + 1);
        }
    }

    #[test]
    fn selection_tables_have_the_shape_of_fips_46_3() {
        // every input bit of E appears: 16 of them twice (the columns the boxes overlap on), P and IP are permutations
        let mut count = [0u8; 33];
        for &e in &E {
            count[usize::from(e)] += 1;
        }
        let twice = count.iter().skip(1).filter(|&&c| c == 2).count();
        let once = count.iter().skip(1).filter(|&&c| c == 1).count();
        assert_eq!((twice, once), (16, 16));
        let mut seen = [false; 33];
        for &p in &P {
            assert!(!seen[usize::from(p)]);
            seen[usize::from(p)] = true;
        }
        // PC-1 drops the eight parity bits 8, 16, ..., 64; PC-2 drops 8 of the 56
        let mut dropped: alloc::vec::Vec<u8> = (1..=64).filter(|n| !PC1.contains(n)).collect();
        dropped.sort_unstable();
        assert_eq!(dropped, [8, 16, 24, 32, 40, 48, 56, 64]);
        assert_eq!(SHIFTS.iter().map(|&s| u32::from(s)).sum::<u32>(), 28);
        let mut pc2 = PC2;
        pc2.sort_unstable();
        pc2.windows(2).for_each(|w| assert!(w[0] < w[1]));
    }

    #[test]
    fn every_row_of_every_sbox_is_a_permutation_of_0_to_15() {
        for (n, sbox) in S.iter().enumerate() {
            for (r, row) in sbox.iter().enumerate() {
                let mut seen = [false; 16];
                for &v in row {
                    assert!(!seen[usize::from(v)], "S{} row {r}", n + 1);
                    seen[usize::from(v)] = true;
                }
            }
        }
    }

    #[test]
    fn the_bitsliced_sboxes_equal_the_tables_for_every_input() {
        // FIPS 46-3 example: S1(011011) is row 1, column 13, which holds 5 = 0101
        assert_eq!(S[0][1][13], 5);
        for (s, table) in S.iter().enumerate() {
            for index in 0..64usize {
                // lane 0 carries the input; a second lane the complement, to catch a lane mix-up
                let b: alloc::vec::Vec<u64> = (0..6)
                    .map(|i| {
                        let bit = ((index >> (5 - i)) & 1) as u64;
                        bit | ((1 - bit) << 1)
                    })
                    .collect();
                let out = sbox(s, &b);
                let (row, col) = (((index >> 4) & 2) | (index & 1), (index >> 1) & 15);
                let want = table[row][col];
                let got = (0..4).fold(0u8, |a, o| (a << 1) | (out[o] & 1) as u8);
                assert_eq!(got, want, "S{} on {index:06b}", s + 1);
                let (row2, col2) = (
                    (((63 - index) >> 4) & 2) | ((63 - index) & 1),
                    ((63 - index) >> 1) & 15,
                );
                let got2 = (0..4).fold(0u8, |a, o| (a << 1) | ((out[o] >> 1) & 1) as u8);
                assert_eq!(got2, table[row2][col2]);
            }
        }
    }

    #[test]
    fn pack_and_unpack_round_trip_and_the_plane_layout() {
        let mut blocks = [[0u8; 8]; 64];
        for (j, b) in blocks.iter_mut().enumerate() {
            for (i, o) in b.iter_mut().enumerate() {
                *o = u8::try_from((j * 8 + i) % 256).unwrap() ^ 0xa5;
            }
        }
        let mut planes = [0u64; 64];
        pack(&blocks, &mut planes);
        // plane 0 is the leftmost bit of the first octet of every block
        for (j, b) in blocks.iter().enumerate() {
            assert_eq!((planes[0] >> j) & 1, u64::from(b[0] >> 7));
            assert_eq!((planes[63] >> j) & 1, u64::from(b[7] & 1));
        }
        let mut back = [[0u8; 8]; 64];
        unpack(&planes, &mut back);
        assert_eq!(back, blocks);
    }

    #[test]
    fn des_known_answers_of_sp_800_20() {
        // Table A.1, rounds 0 and 63 (the plaintext is a single bit); Table A.2 round 0 (a single key bit)
        let des = Des::new(&h8("0101010101010101")).unwrap();
        for (p, c) in [
            ("8000000000000000", "95f8a5e5dd31d900"),
            ("0000000000000001", "166b40b44aba4bd6"),
        ] {
            let mut b = [h8(p)];
            des.encrypt_blocks(&mut b);
            assert_eq!(b[0], h8(c));
            des.decrypt_blocks(&mut b);
            assert_eq!(b[0], h8(p));
        }
        let des = Des::new(&h8("8001010101010101")).unwrap();
        let mut b = [[0u8; 8]];
        des.encrypt_blocks(&mut b);
        assert_eq!(b[0], h8("95a8d72813daa94d"));
    }

    #[test]
    fn three_key_with_equal_keys_is_single_des_and_two_key_repeats_the_first() {
        let k = h8("133457799bbcdff1");
        let des = Des::new(&k).unwrap();
        let tdes = TripleDes::new(&[k, k, k].concat()).unwrap();
        let mut a = [h8("0123456789abcdef"), h8("fedcba9876543210")];
        let mut b = a;
        des.encrypt_blocks(&mut a);
        tdes.encrypt_blocks(&mut b);
        assert_eq!(a, b);
        let k2 = h8("0e329232ea6d0d73");
        let two = TripleDes::new(&[k, k2].concat()).unwrap();
        let three = TripleDes::new(&[k, k2, k].concat()).unwrap();
        let mut a = [h8("0123456789abcdef")];
        let mut b = a;
        two.encrypt_blocks(&mut a);
        three.encrypt_blocks(&mut b);
        assert_eq!(a, b);
        two.decrypt_blocks(&mut a);
        assert_eq!(a, [h8("0123456789abcdef")]);
    }

    #[test]
    fn a_batch_of_many_blocks_equals_one_at_a_time() {
        let tdes = TripleDes::new(&[7u8; 24]).unwrap_or_else(|_| unreachable!());
        let blocks: alloc::vec::Vec<[u8; 8]> = (0..150u32)
            .map(|n| {
                let mut b = [0u8; 8];
                b[..4].copy_from_slice(&n.wrapping_mul(2_654_435_761).to_be_bytes());
                b[4..].copy_from_slice(&n.to_le_bytes());
                b
            })
            .collect();
        let mut all = blocks.clone();
        tdes.encrypt_blocks(&mut all);
        for (one, want) in blocks.iter().zip(&all) {
            let mut b = [*one];
            tdes.encrypt_blocks(&mut b);
            assert_eq!(&b[0], want);
        }
        tdes.decrypt_blocks(&mut all);
        assert_eq!(all, blocks);
    }

    #[test]
    fn key_lengths() {
        for n in [0, 7, 9, 15, 17, 23, 25] {
            assert!(Des::new(&[1u8; 32][..n]).is_err(), "DES {n}");
        }
        for n in [0, 8, 15, 17, 23, 25] {
            assert!(TripleDes::new(&[1u8; 32][..n]).is_err(), "3DES {n}");
        }
        assert!(Des::new(&[1u8; 8]).is_ok());
        assert!(TripleDes::new(&[1u8; 16]).is_ok() && TripleDes::new(&[1u8; 24]).is_ok());
    }

    #[test]
    fn the_key_parity_bits_do_not_matter() {
        let a = Des::new(&h8("133457799bbcdff1")).unwrap();
        let b = Des::new(&h8("123556789abddef0")).unwrap();
        let mut x = [h8("0123456789abcdef")];
        let mut y = x;
        a.encrypt_blocks(&mut x);
        b.encrypt_blocks(&mut y);
        assert_eq!(x, y);
    }

    #[test]
    fn a_dropped_key_schedule_is_wiped() {
        let before = ct::observe::nonzero_drops();
        drop(Des::new(&[0x31; 8]).unwrap());
        assert_eq!(ct::observe::nonzero_drops() - before, 1, "Des");
        drop(TripleDes::new(&[0x31; 24]).unwrap());
        assert_eq!(ct::observe::nonzero_drops() - before, 2, "TripleDes");
    }
}
