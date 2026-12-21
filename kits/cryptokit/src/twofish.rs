//! Twofish (Schneier, Kelsey, Whiting, Wagner, Hall, Ferguson; an AES finalist): the 128-bit block cipher of 16 rounds with a
//! key of 128, 192 or 256 bits. In `default` and `full`: a published cipher, not a broken one, and the
//! `twofish128-cbc`, `twofish192-cbc`, `twofish256-cbc` and `-ctr` forms are still offered by SSH servers (RFC 4253 section
//! 6.3, RFC 4344 section 4). The type implements [`BlockCipher`] with 16-octet blocks. A deployment's refusal is
//! `Alg::Twofish` of [`crate::policy`].
//!
//! # What was read
//!
//! RFC 4253 cites `[TWOFISH]` and **the cipher is in no served source**. The two 8-bit permutations `q0` and `q1` (built
//! from four 4-bit tables each), the MDS and RS matrices (over GF(2^8) modulo `x^8 + x^6 + x^5 + x^3 + 1` and
//! `x^8 + x^6 + x^3 + x^2 + 1`), the `h` function with its one to three extra layers for longer keys, the pseudo-Hadamard
//! transform and the one-bit rotations are the author's knowledge of the AES submission. They are held to oracle data:
//! GNU Nettle 3.x driven through `ctypes`, for the key lengths 16, 24 and 32 octets in ECB, CBC and SDCTR
//! (`tests/data/ssh_ciphers.tsv`, made by `tests/data/ssh_ciphers_oracle.py`), and the all-zero key and block of the
//! Twofish-128 known-answer test in the submission. One implementation is the evidence: every `q` entry and matrix
//! element reaches the output, so a wrong constant fails the rows. Keys of other lengths are not offered (the
//! specification pads them to the next of the three; no protocol here uses that).
//!
//! The block and the key are read as little-endian 32-bit words.
//!
//! # Constant time
//!
//! No table is indexed by a secret: the 4-bit tables of `q0` and `q1` are scanned whole (`crate::sbox`), the matrices are
//! multiplied with masks. The `h` function is computed per call instead of from precomputed key-dependent S-boxes, so
//! there is no key-dependent table to scan. It is slow (a few hundred masked operations per byte). See
//! `docs/notes/constant-time.md`.
//!
//! # FIPS mode
//!
//! Twofish is not approved: in the `fips-mode` feature [`Twofish::new`] returns [`Error::Fips`].

#![allow(
    clippy::many_single_char_names,
    clippy::cast_possible_truncation,
    clippy::similar_names,
    clippy::too_many_lines,
    reason = "the specification's own names (x, y, z, q0, q1, S, K) and 8- and 32-bit word splits"
)]

use crate::{blockcipher::BlockCipher, ct, error::Error, sbox};
use alloc::boxed::Box;

/// The block length in octets.
pub const BLOCK_LEN: usize = 16;

#[cfg(feature = "fips-mode")]
const NOT_APPROVED: &str = "FIPS mode: Twofish is not an approved algorithm (SP 800-131A Rev. 2)";

/// The 4-bit tables `t0..t3` of `q0` and of `q1`.
const Q_T: [[[u8; 16]; 4]; 2] = [
    [
        [8, 1, 7, 13, 6, 15, 3, 2, 0, 11, 5, 9, 14, 12, 10, 4],
        [14, 12, 11, 8, 1, 2, 3, 5, 15, 4, 10, 6, 7, 0, 9, 13],
        [11, 10, 5, 14, 6, 13, 9, 0, 12, 8, 15, 3, 2, 4, 7, 1],
        [13, 7, 15, 4, 1, 2, 6, 14, 9, 11, 3, 0, 8, 5, 12, 10],
    ],
    [
        [2, 8, 11, 13, 15, 7, 6, 14, 3, 1, 9, 4, 0, 10, 12, 5],
        [1, 14, 2, 11, 4, 12, 3, 7, 6, 13, 10, 5, 15, 9, 0, 8],
        [4, 12, 7, 5, 1, 6, 9, 10, 0, 14, 13, 8, 2, 11, 3, 15],
        [11, 9, 5, 1, 12, 3, 13, 14, 6, 4, 7, 15, 2, 0, 8, 10],
    ],
];

/// The MDS matrix, row by row.
const MDS: [[u8; 4]; 4] = [
    [0x01, 0xef, 0x5b, 0x5b],
    [0x5b, 0xef, 0xef, 0x01],
    [0xef, 0x5b, 0x01, 0xef],
    [0xef, 0x01, 0xef, 0x5b],
];

/// The RS matrix, row by row.
const RS: [[u8; 8]; 4] = [
    [0x01, 0xa4, 0x55, 0x87, 0x5a, 0x58, 0xdb, 0x9e],
    [0xa4, 0x56, 0x82, 0xf3, 0x1e, 0xc6, 0x68, 0xe5],
    [0x02, 0xa1, 0xfc, 0xc1, 0x47, 0xae, 0x3d, 0x19],
    [0xa4, 0x55, 0x87, 0x5a, 0x58, 0xdb, 0x9e, 0x03],
];

/// The reduction polynomials (low eight bits): MDS `0x169`, RS `0x14d`.
const MDS_POLY: u8 = 0x69;
const RS_POLY: u8 = 0x4d;

/// `a * b` in GF(2^8) with the given reduction (low eight bits of the polynomial). `b` is a public matrix element; `a` may
/// be secret, so the doubling is by mask.
fn gf_mul(a: u8, b: u8, poly: u8) -> u8 {
    let mut a = a;
    let mut acc = 0u8;
    for bit in 0..8 {
        if (b >> bit) & 1 == 1 {
            acc ^= a;
        }
        let hi = 0u8.wrapping_sub(a >> 7);
        a = (a << 1) ^ (hi & poly);
    }
    acc
}

/// `q0` (`which` = 0) or `q1` (1) of one octet.
fn q(which: usize, x: u8) -> u8 {
    let t = &Q_T[which];
    let ror4 = |v: u8, n: u32| ((v >> n) | (v << (4 - n))) & 15;
    let a0 = x >> 4;
    let b0 = x & 15;
    let a1 = a0 ^ b0;
    let b1 = a0 ^ ror4(b0, 1) ^ ((a0 << 3) & 15);
    let a2 = sbox::lookup_small(&t[0], a1);
    let b2 = sbox::lookup_small(&t[1], b1);
    let a3 = a2 ^ b2;
    let b3 = a2 ^ ror4(b2, 1) ^ ((a2 << 3) & 15);
    let a4 = sbox::lookup_small(&t[2], a3);
    let b4 = sbox::lookup_small(&t[3], b3);
    (b4 << 4) | a4
}

/// Twofish with a key set: the 40 subkeys, then the `k` S-vector words, boxed and wiped on drop.
pub struct Twofish {
    st: ct::Secret<Box<[u32; 44]>>,
    /// Key length in 64-bit units: 2, 3 or 4.
    k: usize,
}

impl core::fmt::Debug for Twofish {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Twofish{ key: <redacted> }")
    }
}

/// Which of `q0` and `q1` each byte takes in the five layers of `h`: the first two are the extra layers of 256- and
/// 192-bit keys, the last three the layers every key has.
const LAYERS: [[usize; 4]; 5] = [
    [1, 0, 0, 1],
    [1, 1, 0, 0],
    [0, 1, 0, 1],
    [0, 0, 1, 1],
    [1, 0, 1, 0],
];

/// `h(x, l)` of the specification: `l` holds `L_0 .. L_(k-1)`, `k` = 2, 3 or 4.
fn h(x: u32, l: &[u32]) -> u32 {
    let k = l.len();
    let first = 4 - k;
    let mut y = x.to_le_bytes();
    for (layer, which) in LAYERS.iter().enumerate().skip(first) {
        for j in 0..4 {
            y[j] = q(which[j], y[j]);
            if layer < 4 {
                y[j] ^= l[k - 1 - (layer - first)].to_le_bytes()[j];
            }
        }
    }
    let mut z = [0u8; 4];
    for (zi, row) in z.iter_mut().zip(MDS.iter()) {
        for (yj, m) in y.iter().zip(row) {
            *zi ^= gf_mul(*yj, *m, MDS_POLY);
        }
    }
    u32::from_le_bytes(z)
}

impl Twofish {
    /// Sets the key: 16, 24 or 32 octets (128, 192 or 256 bits).
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] unless `key` is 16, 24 or 32 octets; [`Error::Fips`] in the FIPS mode.
    pub fn new(key: &[u8]) -> Result<Self, Error> {
        #[cfg(feature = "fips-mode")]
        crate::fips::restrict(false, NOT_APPROVED)?;
        if !matches!(key.len(), 16 | 24 | 32) {
            return Err(Error::Invalid("Twofish key length"));
        }
        let k = key.len() / 8;
        let mut m = ct::Secret::new([0u32; 8]);
        for (w, c) in m.iter_mut().zip(key.chunks_exact(4)) {
            *w = u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
        }
        let mut me = ct::Secret::new([0u32; 4]);
        let mut mo = ct::Secret::new([0u32; 4]);
        for i in 0..k {
            me[i] = m[2 * i];
            mo[i] = m[2 * i + 1];
        }
        // S_i = RS * (key octets 8i .. 8i+7); the vector is used as (S_(k-1), .., S_0)
        let mut st = ct::Secret::new(Box::new([0u32; 44]));
        for i in 0..k {
            let mut s = [0u8; 4];
            for (si, row) in s.iter_mut().zip(RS.iter()) {
                for (j, r) in row.iter().enumerate() {
                    *si ^= gf_mul(key[8 * i + j], *r, RS_POLY);
                }
            }
            st[40 + (k - 1 - i)] = u32::from_le_bytes(s);
        }
        for i in 0..20u32 {
            let a = h(2 * i * 0x0101_0101, &me[..k]);
            let b = h((2 * i + 1) * 0x0101_0101, &mo[..k]).rotate_left(8);
            let a_plus_b = a.wrapping_add(b);
            st[2 * i as usize] = a_plus_b;
            st[2 * i as usize + 1] = a.wrapping_add(b.wrapping_mul(2)).rotate_left(9);
        }
        Ok(Self { st, k })
    }

    /// [`Twofish::new`] after the rules of `policy`: the algorithm must be allowed (`Alg::Twofish`).
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] for a refusal; otherwise as [`Twofish::new`].
    pub fn new_under_policy(key: &[u8], policy: &crate::policy::Policy) -> Result<Self, Error> {
        policy.check_alg(crate::policy::Alg::Twofish)?;
        Self::new(key)
    }

    fn g(&self, x: u32) -> u32 {
        h(x, &self.st[40..40 + self.k])
    }

    /// The round function: `(F0, F1)` for the round with subkeys `K[2r + 8]` and `K[2r + 9]`.
    fn f(&self, r0: u32, r1: u32, round: usize) -> (u32, u32) {
        let t0 = self.g(r0);
        let t1 = self.g(r1.rotate_left(8));
        (
            t0.wrapping_add(t1).wrapping_add(self.st[2 * round + 8]),
            t0.wrapping_add(t1.wrapping_mul(2))
                .wrapping_add(self.st[2 * round + 9]),
        )
    }

    fn crypt(&self, block: &mut [u8; 16], decrypt: bool) {
        let mut w = ct::Secret::new([0u32; 4]);
        for (x, c) in w.iter_mut().zip(block.chunks_exact(4)) {
            *x = u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
        }
        if decrypt {
            // output whitening K[4..8] undone, then the rounds backwards
            let mut r = [
                w[0] ^ self.st[4],
                w[1] ^ self.st[5],
                w[2] ^ self.st[6],
                w[3] ^ self.st[7],
            ];
            // the state after the sixteenth round, before the final swap is undone
            r = [r[2], r[3], r[0], r[1]];
            for round in (0..16).rev() {
                // the round took (R0, R1, R2, R3) to (R2', R3', R0, R1), so R0 and R1 are the last two words
                let [n0, n1, n2, n3] = r;
                let (f0, f1) = self.f(n2, n3, round);
                r = [n2, n3, n0.rotate_left(1) ^ f0, (n1 ^ f1).rotate_right(1)];
            }
            for (i, v) in r.iter().enumerate() {
                w[i] = v ^ self.st[i];
            }
        } else {
            let mut r = [
                w[0] ^ self.st[0],
                w[1] ^ self.st[1],
                w[2] ^ self.st[2],
                w[3] ^ self.st[3],
            ];
            for round in 0..16 {
                let (f0, f1) = self.f(r[0], r[1], round);
                let n2 = (r[2] ^ f0).rotate_right(1);
                let n3 = r[3].rotate_left(1) ^ f1;
                r = [n2, n3, r[0], r[1]];
            }
            // undo the last swap, whiten
            w[0] = r[2] ^ self.st[4];
            w[1] = r[3] ^ self.st[5];
            w[2] = r[0] ^ self.st[6];
            w[3] = r[1] ^ self.st[7];
        }
        for (c, x) in block.chunks_exact_mut(4).zip(w.iter()) {
            c.copy_from_slice(&x.to_le_bytes());
        }
    }
}

impl BlockCipher for Twofish {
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
        let c = Twofish::new(&[0x42; 16]).unwrap();
        let before = ct::observe::nonzero_drops();
        drop(c);
        assert_eq!(ct::observe::nonzero_drops() - before, 1);
    }
}
