//! Magma, the 64-bit block cipher of GOST R 34.12-2015 with a 256-bit key (RFC 8891).
//!
//! It is the 64-bit cipher of the Russian GOST suites (the revised GOST 28147-89 with the fixed S-box set of RFC 8891
//! section 4.1 and a big-endian key). The type implements [`BlockCipher`] with 8-octet blocks, so CBC, CTR and CMAC of this
//! crate run over it, and MGM (`crate::mgm`) is its AEAD. A 64-bit block limits one key to a few hundred megabytes in any
//! mode (the birthday bound); that is a policy and a protocol's rule, not this module's. A deployment's refusal is
//! `Alg::Magma` of [`crate::policy`].
//!
//! # Constant time
//!
//! The eight 4-bit substitutions are 16-entry tables indexed by (data + round key) nibbles: every lookup scans the whole
//! 16-entry table and selects by mask (`crate::sbox`). The additions and the rotation by 11 are word operations.
//!
//! # FIPS mode
//!
//! Magma is not an approved algorithm: in the `fips-mode` feature the key is refused.

#![allow(
    clippy::many_single_char_names,
    clippy::cast_possible_truncation,
    clippy::doc_markdown,
    clippy::similar_names,
    clippy::too_many_lines,
    reason = "the specifications' own names (L, R, K, S, x0..x15, a_1, a_0) and 8-, 16-, 32- and 64-bit word splits of the algorithms"
)]

use crate::{blockcipher::BlockCipher, ct, error::Error, sbox};
use alloc::boxed::Box;

/// The block length in octets.
pub const BLOCK_LEN: usize = 8;

/// The key length in octets.
pub const KEY_LEN: usize = 32;

/// The substitutions Pi'_0 to Pi'_7 of RFC 8891 section 4.1.
const PI: [[u8; 16]; 8] = [
    [12, 4, 6, 2, 10, 5, 11, 9, 14, 8, 13, 7, 0, 3, 15, 1],
    [6, 8, 2, 3, 9, 10, 5, 12, 1, 14, 4, 7, 11, 13, 0, 15],
    [11, 3, 5, 8, 2, 15, 10, 13, 14, 1, 7, 4, 12, 9, 6, 0],
    [12, 8, 2, 1, 13, 4, 15, 6, 7, 0, 10, 5, 3, 14, 9, 11],
    [7, 15, 5, 10, 8, 1, 6, 13, 0, 9, 3, 14, 11, 4, 2, 12],
    [5, 13, 15, 6, 9, 2, 12, 10, 11, 7, 8, 1, 4, 3, 14, 0],
    [8, 14, 2, 5, 6, 9, 1, 12, 15, 4, 11, 0, 13, 10, 3, 7],
    [1, 7, 14, 13, 0, 5, 8, 3, 4, 15, 10, 6, 9, 12, 11, 2],
];

/// `t` (RFC 8891 section 4.2): `Pi_7(a_7) || ... || Pi_0(a_0)` on the eight nibbles of `a`.
fn t(a: u32) -> u32 {
    let mut out = 0u32;
    for (i, pi) in PI.iter().enumerate() {
        let nib = ((a >> (4 * i)) & 0xf) as u8;
        out |= u32::from(sbox::lookup_small(pi, nib)) << (4 * i);
    }
    out
}

/// `g[k](a) = t(a [+] k) <<< 11`.
fn g(k: u32, a: u32) -> u32 {
    t(a.wrapping_add(k)).rotate_left(11)
}

/// Magma with a key set.
pub struct Magma {
    /// `K_1..K_8` (the schedule of RFC 8891 section 4.3 repeats them), boxed and wiped on drop.
    keys: ct::Secret<Box<[u32; 8]>>,
}

impl core::fmt::Debug for Magma {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Magma{ key: <redacted> }")
    }
}

#[cfg(feature = "fips-mode")]
const NOT_APPROVED: &str = "FIPS mode: Magma is not an approved algorithm (SP 800-131A Rev. 2)";

impl Magma {
    /// Sets the key from 32 octets.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] unless `key` is 32 octets; [`Error::Fips`] in the FIPS mode.
    pub fn new(key: &[u8]) -> Result<Self, Error> {
        #[cfg(feature = "fips-mode")]
        crate::fips::restrict(false, NOT_APPROVED)?;
        let key: &[u8; 32] = key
            .try_into()
            .map_err(|_| Error::Invalid("Magma key length"))?;
        let mut keys = ct::Secret::new(Box::new([0u32; 8]));
        for (k, w) in keys.iter_mut().zip(key.chunks_exact(4)) {
            *k = u32::from_be_bytes([w[0], w[1], w[2], w[3]]);
        }
        Ok(Self { keys })
    }

    /// `K_(i+1)` for round index `i` of 0 to 31 (K_1..K_24 cycle through K_1..K_8, K_25..K_32 run back).
    fn round_key(&self, i: usize) -> u32 {
        if i < 24 {
            self.keys[i % 8]
        } else {
            self.keys[7 - i % 8]
        }
    }

    fn crypt(&self, block: &mut [u8; 8], decrypt: bool) {
        let mut a1 = u32::from_be_bytes([block[0], block[1], block[2], block[3]]);
        let mut a0 = u32::from_be_bytes([block[4], block[5], block[6], block[7]]);
        for r in 0..31 {
            let k = self.round_key(if decrypt { 31 - r } else { r });
            // G[k](a_1, a_0) = (a_0, g[k](a_0) ^ a_1)
            (a1, a0) = (a0, g(k, a0) ^ a1);
        }
        let k = self.round_key(if decrypt { 0 } else { 31 });
        // G*[k](a_1, a_0) = (g[k](a_0) ^ a_1) || a_0
        block[..4].copy_from_slice(&(g(k, a0) ^ a1).to_be_bytes());
        block[4..].copy_from_slice(&a0.to_be_bytes());
        a1 = 0;
        a0 = 0;
        core::hint::black_box((&a1, &a0));
    }
}

impl Magma {
    /// [`Magma::new`] after the rules of `policy`: the algorithm must be allowed (`Alg::Magma`).
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] for a refusal; otherwise as [`Magma::new`].
    pub fn new_under_policy(key: &[u8], policy: &crate::policy::Policy) -> Result<Self, Error> {
        policy.check_alg(crate::policy::Alg::Magma)?;
        Self::new(key)
    }
}

impl BlockCipher for Magma {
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

    /// RFC 8891 appendix A.1 (t) and A.2 (g).
    #[test]
    fn t_and_g_examples() {
        for (a, b) in [
            (0xfdb9_7531, 0x2a19_6f34),
            (0x2a19_6f34, 0xebd9_f03a),
            (0xebd9_f03a, 0xb039_bb3d),
            (0xb039_bb3d, 0x6869_5433),
        ] {
            assert_eq!(t(a), b);
        }
        for (k, a, b) in [
            (0x8765_4321, 0xfedc_ba98, 0xfdcb_c20c),
            (0xfdcb_c20c, 0x8765_4321, 0x7e79_1a4b),
            (0x7e79_1a4b, 0xfdcb_c20c, 0xc765_49ec),
            (0xc765_49ec, 0x7e79_1a4b, 0x9791_c849),
        ] {
            assert_eq!(g(k, a), b);
        }
    }

    /// RFC 8891 appendix A.3: the 32 round keys.
    #[test]
    fn key_schedule_of_appendix_a3() {
        let key = [
            0xff, 0xee, 0xdd, 0xcc, 0xbb, 0xaa, 0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22,
            0x11, 0x00, 0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa, 0xfb,
            0xfc, 0xfd, 0xfe, 0xff,
        ];
        let m = Magma::new(&key).unwrap();
        let first = [
            0xffee_ddcc,
            0xbbaa_9988,
            0x7766_5544,
            0x3322_1100,
            0xf0f1_f2f3,
            0xf4f5_f6f7,
            0xf8f9_fafb,
            0xfcfd_feff,
        ];
        for i in 0..24 {
            assert_eq!(m.round_key(i), first[i % 8], "K_{}", i + 1);
        }
        let last = [
            0xfcfd_feff,
            0xf8f9_fafb,
            0xf4f5_f6f7,
            0xf0f1_f2f3,
            0x3322_1100,
            0x7766_5544,
            0xbbaa_9988,
            0xffee_ddcc,
        ];
        for i in 24..32 {
            assert_eq!(m.round_key(i), last[i - 24], "K_{}", i + 1);
        }
    }
}
