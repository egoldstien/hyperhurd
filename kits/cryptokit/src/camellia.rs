//! Camellia (RFC 3713), the 128-bit block cipher with 128-, 192- and 256-bit keys, **legacy**: in `full`, never in
//! `default`.
//!
//! It is the block cipher of the TLS `TLS_RSA_WITH_CAMELLIA_*` suites, of IPsec (`ESP`, `IKE`), of OpenPGP and of S/MIME.
//! The type implements [`BlockCipher`], so CBC, CTR, CMAC, CCM and GCM of this crate run over it (the two AEADs through
//! `crate::ccm::Ccm` and `crate::gcm::GcmWith`). Nothing in this module refuses a key size: all three of the RFC are
//! built; what a deployment refuses is a [`crate::policy::Policy`] (`Alg::Camellia`).
//!
//! # Constant time
//!
//! SBOX1 is a 256-entry table indexed by (key XOR data) octets. Every lookup here scans all 256 entries and selects by
//! mask (`crate::sbox`); SBOX2 to SBOX4 are rotations of SBOX1's output (and of the index, for SBOX4) exactly as RFC 3713
//! section 2.4.1 defines them, so only that one table exists. FL, FLINV and the key schedule are rotations, XORs, ANDs and
//! ORs. No branch or address depends on a key or data octet. See `docs/notes/constant-time.md`.
//!
//! # FIPS mode
//!
//! Camellia is not an approved algorithm of SP 800-131A: in the `fips-mode` feature the key is refused and the block
//! functions panic if reached some other way (as DES does).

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
pub const BLOCK_LEN: usize = 16;

/// SBOX1 of RFC 3713 section 2.4.1, read from the RFC text by a script (the spot check the text gives, `SBOX1[0x3d] = 86`,
/// is a unit test).
const SBOX1: [u8; 256] = [
    0x70, 0x82, 0x2c, 0xec, 0xb3, 0x27, 0xc0, 0xe5, 0xe4, 0x85, 0x57, 0x35, 0xea, 0x0c, 0xae, 0x41,
    0x23, 0xef, 0x6b, 0x93, 0x45, 0x19, 0xa5, 0x21, 0xed, 0x0e, 0x4f, 0x4e, 0x1d, 0x65, 0x92, 0xbd,
    0x86, 0xb8, 0xaf, 0x8f, 0x7c, 0xeb, 0x1f, 0xce, 0x3e, 0x30, 0xdc, 0x5f, 0x5e, 0xc5, 0x0b, 0x1a,
    0xa6, 0xe1, 0x39, 0xca, 0xd5, 0x47, 0x5d, 0x3d, 0xd9, 0x01, 0x5a, 0xd6, 0x51, 0x56, 0x6c, 0x4d,
    0x8b, 0x0d, 0x9a, 0x66, 0xfb, 0xcc, 0xb0, 0x2d, 0x74, 0x12, 0x2b, 0x20, 0xf0, 0xb1, 0x84, 0x99,
    0xdf, 0x4c, 0xcb, 0xc2, 0x34, 0x7e, 0x76, 0x05, 0x6d, 0xb7, 0xa9, 0x31, 0xd1, 0x17, 0x04, 0xd7,
    0x14, 0x58, 0x3a, 0x61, 0xde, 0x1b, 0x11, 0x1c, 0x32, 0x0f, 0x9c, 0x16, 0x53, 0x18, 0xf2, 0x22,
    0xfe, 0x44, 0xcf, 0xb2, 0xc3, 0xb5, 0x7a, 0x91, 0x24, 0x08, 0xe8, 0xa8, 0x60, 0xfc, 0x69, 0x50,
    0xaa, 0xd0, 0xa0, 0x7d, 0xa1, 0x89, 0x62, 0x97, 0x54, 0x5b, 0x1e, 0x95, 0xe0, 0xff, 0x64, 0xd2,
    0x10, 0xc4, 0x00, 0x48, 0xa3, 0xf7, 0x75, 0xdb, 0x8a, 0x03, 0xe6, 0xda, 0x09, 0x3f, 0xdd, 0x94,
    0x87, 0x5c, 0x83, 0x02, 0xcd, 0x4a, 0x90, 0x33, 0x73, 0x67, 0xf6, 0xf3, 0x9d, 0x7f, 0xbf, 0xe2,
    0x52, 0x9b, 0xd8, 0x26, 0xc8, 0x37, 0xc6, 0x3b, 0x81, 0x96, 0x6f, 0x4b, 0x13, 0xbe, 0x63, 0x2e,
    0xe9, 0x79, 0xa7, 0x8c, 0x9f, 0x6e, 0xbc, 0x8e, 0x29, 0xf5, 0xf9, 0xb6, 0x2f, 0xfd, 0xb4, 0x59,
    0x78, 0x98, 0x06, 0x6a, 0xe7, 0x46, 0x71, 0xba, 0xd4, 0x25, 0xab, 0x42, 0x88, 0xa2, 0x8d, 0xfa,
    0x72, 0x07, 0xb9, 0x55, 0xf8, 0xee, 0xac, 0x0a, 0x36, 0x49, 0x2a, 0x68, 0x3c, 0x38, 0xf1, 0xa4,
    0x40, 0x28, 0xd3, 0x7b, 0xbb, 0xc9, 0x43, 0xc1, 0x15, 0xe3, 0xad, 0xf4, 0x77, 0xc7, 0x80, 0x9e,
];

/// Sigma1 to Sigma6 (RFC 3713 section 2.2).
const SIGMA: [u64; 6] = [
    0xA09E_667F_3BCC_908B,
    0xB67A_E858_4CAA_73B2,
    0xC6EF_372F_E94F_82BE,
    0x54FF_53A5_F1D3_6F1C,
    0x10E5_27FA_DE68_2D1D,
    0xB056_88C2_B3E6_C1FD,
];

#[inline]
fn s1(x: u8) -> u8 {
    sbox::lookup8(&SBOX1, x)
}

/// The F-function (RFC 3713 section 2.4.1).
fn f(f_in: u64, ke: u64) -> u64 {
    let x = (f_in ^ ke).to_be_bytes();
    let t1 = s1(x[0]);
    let t2 = s1(x[1]).rotate_left(1);
    let t3 = s1(x[2]).rotate_left(7);
    let t4 = s1(x[3].rotate_left(1));
    let t5 = s1(x[4]).rotate_left(1);
    let t6 = s1(x[5]).rotate_left(7);
    let t7 = s1(x[6].rotate_left(1));
    let t8 = s1(x[7]);
    u64::from_be_bytes([
        t1 ^ t3 ^ t4 ^ t6 ^ t7 ^ t8,
        t1 ^ t2 ^ t4 ^ t5 ^ t7 ^ t8,
        t1 ^ t2 ^ t3 ^ t5 ^ t6 ^ t8,
        t2 ^ t3 ^ t4 ^ t5 ^ t6 ^ t7,
        t1 ^ t2 ^ t6 ^ t7 ^ t8,
        t2 ^ t3 ^ t5 ^ t7 ^ t8,
        t3 ^ t4 ^ t5 ^ t6 ^ t8,
        t1 ^ t4 ^ t5 ^ t6 ^ t7,
    ])
}

/// FL (RFC 3713 section 2.4.2).
fn fl(fl_in: u64, ke: u64) -> u64 {
    let (mut x1, mut x2) = ((fl_in >> 32) as u32, fl_in as u32);
    let (k1, k2) = ((ke >> 32) as u32, ke as u32);
    x2 ^= (x1 & k1).rotate_left(1);
    x1 ^= x2 | k2;
    (u64::from(x1) << 32) | u64::from(x2)
}

/// FLINV (RFC 3713 section 2.4.2).
fn flinv(fl_in: u64, ke: u64) -> u64 {
    let (mut y1, mut y2) = ((fl_in >> 32) as u32, fl_in as u32);
    let (k1, k2) = ((ke >> 32) as u32, ke as u32);
    y1 ^= y2 | k2;
    y2 ^= (y1 & k1).rotate_left(1);
    (u64::from(y1) << 32) | u64::from(y2)
}

/// Where a subkey is: slots 0 to 3 are kw1 to kw4, 4 to 27 are k1 to k24, 28 to 33 are ke1 to ke6.
const SLOTS: usize = 34;

/// One subkey of RFC 3713 section 2.2: `(slot, source, rotation, half)`, the source being KL (0), KR (1), KA (2) or
/// KB (3) and the half the upper (true) or the lower 64 bits of the rotated 128-bit value.
type Sub = (usize, u8, u32, bool);

/// The 128-bit-key subkeys, in the order of RFC 3713 section 2.2 (kw1, kw2, k1, k2, ... as the RFC lists them).
const SUBS_128: [Sub; 26] = [
    (0, 0, 0, true),
    (1, 0, 0, false),
    (4, 2, 0, true),
    (5, 2, 0, false),
    (6, 0, 15, true),
    (7, 0, 15, false),
    (8, 2, 15, true),
    (9, 2, 15, false),
    (28, 2, 30, true),
    (29, 2, 30, false),
    (10, 0, 45, true),
    (11, 0, 45, false),
    (12, 2, 45, true),
    (13, 0, 60, false),
    (14, 2, 60, true),
    (15, 2, 60, false),
    (30, 0, 77, true),
    (31, 0, 77, false),
    (16, 0, 94, true),
    (17, 0, 94, false),
    (18, 2, 94, true),
    (19, 2, 94, false),
    (20, 0, 111, true),
    (21, 0, 111, false),
    (2, 2, 111, true),
    (3, 2, 111, false),
];

/// The 192- and 256-bit-key subkeys of RFC 3713 section 2.2.
const SUBS_256: [Sub; 34] = [
    (0, 0, 0, true),
    (1, 0, 0, false),
    (4, 3, 0, true),
    (5, 3, 0, false),
    (6, 1, 15, true),
    (7, 1, 15, false),
    (8, 2, 15, true),
    (9, 2, 15, false),
    (28, 1, 30, true),
    (29, 1, 30, false),
    (10, 3, 30, true),
    (11, 3, 30, false),
    (12, 0, 45, true),
    (13, 0, 45, false),
    (14, 2, 45, true),
    (15, 2, 45, false),
    (30, 0, 60, true),
    (31, 0, 60, false),
    (16, 1, 60, true),
    (17, 1, 60, false),
    (18, 3, 60, true),
    (19, 3, 60, false),
    (20, 0, 77, true),
    (21, 0, 77, false),
    (32, 2, 77, true),
    (33, 2, 77, false),
    (22, 1, 94, true),
    (23, 1, 94, false),
    (24, 2, 94, true),
    (25, 2, 94, false),
    (26, 0, 111, true),
    (27, 0, 111, false),
    (2, 3, 111, true),
    (3, 3, 111, false),
];

/// The encryption schedule and the decryption schedule (the subkeys of the first in the reverse order, RFC 3713 section
/// 2.3.3), each `kw1..kw4, k1..k24, ke1..ke6` as in [`SLOTS`].
type Schedules = [[u64; SLOTS]; 2];

/// Camellia with a key set.
pub struct Camellia {
    /// Both schedules, boxed so that moving a `Camellia` moves a pointer, and wiped when it drops.
    keys: ct::Secret<Box<Schedules>>,
    /// 18 for a 128-bit key, 24 for 192 and 256 bits.
    rounds: usize,
}

impl core::fmt::Debug for Camellia {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Camellia{ key: <redacted> }")
    }
}

#[cfg(feature = "fips-mode")]
const NOT_APPROVED: &str = "FIPS mode: Camellia is not an approved algorithm (SP 800-131A Rev. 2)";

impl Camellia {
    /// Sets the key: 16, 24 or 32 octets.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] unless `key` is 16, 24 or 32 octets; [`Error::Fips`] in the FIPS mode, which refuses Camellia.
    pub fn new(key: &[u8]) -> Result<Self, Error> {
        #[cfg(feature = "fips-mode")]
        crate::fips::restrict(false, NOT_APPROVED)?;
        let be128 = |b: &[u8]| -> u128 {
            let mut a = [0u8; 16];
            a.copy_from_slice(b);
            u128::from_be_bytes(a)
        };
        let (kl, kr) = match key.len() {
            16 => (be128(key), 0u128),
            24 => {
                let mut r = [0u8; 8];
                r.copy_from_slice(&key[16..]);
                let r = u64::from_be_bytes(r);
                (be128(&key[..16]), (u128::from(r) << 64) | u128::from(!r))
            }
            32 => (be128(&key[..16]), be128(&key[16..])),
            _ => return Err(Error::Invalid("Camellia key length")),
        };
        // KA and KB (RFC 3713 section 2.2)
        let half = |x: u128| ((x >> 64) as u64, x as u64);
        let (mut d1, mut d2) = half(kl ^ kr);
        d2 ^= f(d1, SIGMA[0]);
        d1 ^= f(d2, SIGMA[1]);
        let (l1, l2) = half(kl);
        d1 ^= l1;
        d2 ^= l2;
        d2 ^= f(d1, SIGMA[2]);
        d1 ^= f(d2, SIGMA[3]);
        let ka = (u128::from(d1) << 64) | u128::from(d2);
        let (mut e1, mut e2) = half(ka ^ kr);
        e2 ^= f(e1, SIGMA[4]);
        e1 ^= f(e2, SIGMA[5]);
        let kb = (u128::from(e1) << 64) | u128::from(e2);
        let sources = [kl, kr, ka, kb];
        let subs: &[Sub] = if key.len() == 16 {
            &SUBS_128
        } else {
            &SUBS_256
        };
        let rounds = if key.len() == 16 { 18 } else { 24 };
        let mut keys = ct::Secret::new(Box::new([[0u64; SLOTS]; 2]));
        for &(slot, src, rot, upper) in subs {
            let v = sources[usize::from(src)].rotate_left(rot);
            keys[0][slot] = if upper { (v >> 64) as u64 } else { v as u64 };
        }
        // the decryption schedule: kw1 <-> kw3, kw2 <-> kw4, k_i <-> k_(rounds+1-i), ke_j <-> ke_(rounds/3+1-j)
        let enc = keys[0];
        let dec = &mut keys[1];
        dec[0] = enc[2];
        dec[1] = enc[3];
        dec[2] = enc[0];
        dec[3] = enc[1];
        for i in 0..rounds {
            dec[4 + i] = enc[4 + rounds - 1 - i];
        }
        let nke = rounds / 3 - 2;
        for j in 0..nke {
            dec[28 + j] = enc[28 + nke - 1 - j];
        }
        let mut enc = enc;
        ct::zeroize_u64(&mut enc);
        let mut sources = sources;
        // `u128` has no wipe helper: overwrite through the two halves
        sources.fill(0);
        core::hint::black_box(&sources);
        Ok(Self { keys, rounds })
    }

    /// One block under schedule `which` (0 encrypts, 1 decrypts).
    fn crypt(&self, block: &mut [u8; 16], which: usize) {
        let ks = &self.keys[which];
        let mut d1 = u64::from_be_bytes([
            block[0], block[1], block[2], block[3], block[4], block[5], block[6], block[7],
        ]);
        let mut d2 = u64::from_be_bytes([
            block[8], block[9], block[10], block[11], block[12], block[13], block[14], block[15],
        ]);
        d1 ^= ks[0];
        d2 ^= ks[1];
        for r in (0..self.rounds).step_by(2) {
            d2 ^= f(d1, ks[4 + r]);
            d1 ^= f(d2, ks[5 + r]);
            if (r + 2) % 6 == 0 && r + 2 != self.rounds {
                let j = (r + 2) / 6 - 1;
                d1 = fl(d1, ks[28 + 2 * j]);
                d2 = flinv(d2, ks[29 + 2 * j]);
            }
        }
        d2 ^= ks[2];
        d1 ^= ks[3];
        block[..8].copy_from_slice(&d2.to_be_bytes());
        block[8..].copy_from_slice(&d1.to_be_bytes());
        d1 = 0;
        d2 = 0;
        core::hint::black_box((&d1, &d2));
    }
}

impl Camellia {
    /// [`Camellia::new`] after the rules of `policy`: the algorithm must be allowed (`Alg::Camellia`).
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] for a refusal; otherwise as [`Camellia::new`].
    pub fn new_under_policy(key: &[u8], policy: &crate::policy::Policy) -> Result<Self, Error> {
        policy.check_alg(crate::policy::Alg::Camellia)?;
        Self::new(key)
    }
}

impl BlockCipher for Camellia {
    const BLOCK_LEN: usize = BLOCK_LEN;
    type Block = [u8; 16];

    fn encrypt_blocks(&self, blocks: &mut [[u8; 16]]) {
        #[cfg(feature = "fips-mode")]
        crate::fips::forbid(NOT_APPROVED);
        for b in blocks {
            self.crypt(b, 0);
        }
    }

    fn decrypt_blocks(&self, blocks: &mut [[u8; 16]]) {
        #[cfg(feature = "fips-mode")]
        crate::fips::forbid(NOT_APPROVED);
        for b in blocks {
            self.crypt(b, 1);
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

    #[test]
    fn the_rfc_spot_check_of_sbox1() {
        assert_eq!(SBOX1[0x3d], 86);
    }

    #[test]
    fn sbox1_is_a_permutation() {
        let mut seen = [false; 256];
        for &v in &SBOX1 {
            seen[usize::from(v)] = true;
        }
        assert!(seen.iter().all(|&s| s));
    }
}
