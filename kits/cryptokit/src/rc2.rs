//! RC2 (RFC 2268), the 64-bit block cipher with a variable-length key of 1 to 128 octets and an effective key length of
//! 1 to 1024 bits, **legacy**: in `full`, never in `default`.
//!
//! It is here because PKCS #12, S/MIME and CMS (`rc2-cbc`, the `pbeWithSHA1And40BitRC2-CBC` of PKCS #12) still carry it.
//! Every key length and every effective key length of the RFC is built (the 40-bit and 128-bit forms of those protocols
//! among them); the type implements [`BlockCipher`] with 8-octet blocks. A deployment's refusal is `Alg::Rc2` of
//! [`crate::policy`].
//!
//! # Constant time
//!
//! RC2 indexes tables by secret octets twice: PITABLE in the key expansion and the expanded key `K[R[i-1] & 63]` in each
//! mash step. Both are done by scanning the whole table and selecting by mask (`crate::sbox` for PITABLE, a local scan
//! of the 64 key words for the mash). The mix steps are 16-bit additions, ANDs and rotations. The key length and the
//! effective key length are public. See `docs/notes/constant-time.md`.
//!
//! # FIPS mode
//!
//! RC2 is not approved: in the `fips-mode` feature the key is refused.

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

/// PITABLE of RFC 2268 section 2.
const PITABLE: [u8; 256] = [
    0xd9, 0x78, 0xf9, 0xc4, 0x19, 0xdd, 0xb5, 0xed, 0x28, 0xe9, 0xfd, 0x79, 0x4a, 0xa0, 0xd8, 0x9d,
    0xc6, 0x7e, 0x37, 0x83, 0x2b, 0x76, 0x53, 0x8e, 0x62, 0x4c, 0x64, 0x88, 0x44, 0x8b, 0xfb, 0xa2,
    0x17, 0x9a, 0x59, 0xf5, 0x87, 0xb3, 0x4f, 0x13, 0x61, 0x45, 0x6d, 0x8d, 0x09, 0x81, 0x7d, 0x32,
    0xbd, 0x8f, 0x40, 0xeb, 0x86, 0xb7, 0x7b, 0x0b, 0xf0, 0x95, 0x21, 0x22, 0x5c, 0x6b, 0x4e, 0x82,
    0x54, 0xd6, 0x65, 0x93, 0xce, 0x60, 0xb2, 0x1c, 0x73, 0x56, 0xc0, 0x14, 0xa7, 0x8c, 0xf1, 0xdc,
    0x12, 0x75, 0xca, 0x1f, 0x3b, 0xbe, 0xe4, 0xd1, 0x42, 0x3d, 0xd4, 0x30, 0xa3, 0x3c, 0xb6, 0x26,
    0x6f, 0xbf, 0x0e, 0xda, 0x46, 0x69, 0x07, 0x57, 0x27, 0xf2, 0x1d, 0x9b, 0xbc, 0x94, 0x43, 0x03,
    0xf8, 0x11, 0xc7, 0xf6, 0x90, 0xef, 0x3e, 0xe7, 0x06, 0xc3, 0xd5, 0x2f, 0xc8, 0x66, 0x1e, 0xd7,
    0x08, 0xe8, 0xea, 0xde, 0x80, 0x52, 0xee, 0xf7, 0x84, 0xaa, 0x72, 0xac, 0x35, 0x4d, 0x6a, 0x2a,
    0x96, 0x1a, 0xd2, 0x71, 0x5a, 0x15, 0x49, 0x74, 0x4b, 0x9f, 0xd0, 0x5e, 0x04, 0x18, 0xa4, 0xec,
    0xc2, 0xe0, 0x41, 0x6e, 0x0f, 0x51, 0xcb, 0xcc, 0x24, 0x91, 0xaf, 0x50, 0xa1, 0xf4, 0x70, 0x39,
    0x99, 0x7c, 0x3a, 0x85, 0x23, 0xb8, 0xb4, 0x7a, 0xfc, 0x02, 0x36, 0x5b, 0x25, 0x55, 0x97, 0x31,
    0x2d, 0x5d, 0xfa, 0x98, 0xe3, 0x8a, 0x92, 0xae, 0x05, 0xdf, 0x29, 0x10, 0x67, 0x6c, 0xba, 0xc9,
    0xd3, 0x00, 0xe6, 0xcf, 0xe1, 0x9e, 0xa8, 0x2c, 0x63, 0x16, 0x01, 0x3f, 0x58, 0xe2, 0x89, 0xa9,
    0x0d, 0x38, 0x34, 0x1b, 0xab, 0x33, 0xff, 0xb0, 0xbb, 0x48, 0x0c, 0x5f, 0xb9, 0xb1, 0xcd, 0x2e,
    0xc5, 0xf3, 0xdb, 0x47, 0xe5, 0xa5, 0x9c, 0x77, 0x0a, 0xa6, 0x20, 0x68, 0xfe, 0x7f, 0xc1, 0xad,
];

/// `s[0..4]` of RFC 2268 section 3.1.
const S: [u32; 4] = [1, 2, 3, 5];

/// `K[idx & 63]` by a scan of the 64 key words.
fn key_word(k: &[u32; 64], idx: u16) -> u16 {
    let want = u32::from(idx & 63);
    let mut out = 0u32;
    for (i, &w) in k.iter().enumerate() {
        let d = (i as u32) ^ want;
        let eq = 0u32.wrapping_sub((d.wrapping_sub(1) >> 8) & 1);
        out |= w & eq;
    }
    core::hint::black_box(out) as u16
}

/// RC2 with a key set.
pub struct Rc2 {
    /// The expanded key `K[0..64]`, one word per `u32`, boxed and wiped on drop.
    k: ct::Secret<Box<[u32; 64]>>,
}

impl core::fmt::Debug for Rc2 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Rc2{ key: <redacted> }")
    }
}

#[cfg(feature = "fips-mode")]
const NOT_APPROVED: &str = "FIPS mode: RC2 is not an approved algorithm (SP 800-131A Rev. 2)";

impl Rc2 {
    /// Expands `key` (1 to 128 octets, `T` of RFC 2268 section 2) for an effective key length of `effective_bits`
    /// (`T1`, 1 to 1024). The effective length of the 40-bit PKCS #12 key is 40, of the usual 128-bit key 128; `8 * T`
    /// is the length the RFC's own implementation used and `1024` leaves the key unreduced.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] unless `key` is 1 to 128 octets and `effective_bits` 1 to 1024; [`Error::Fips`] in the FIPS mode.
    pub fn new(key: &[u8], effective_bits: usize) -> Result<Self, Error> {
        #[cfg(feature = "fips-mode")]
        crate::fips::restrict(false, NOT_APPROVED)?;
        let t = key.len();
        if !(1..=128).contains(&t) {
            return Err(Error::Invalid("RC2 key length"));
        }
        if !(1..=1024).contains(&effective_bits) {
            return Err(Error::Invalid("RC2 effective key length"));
        }
        let t8 = effective_bits.div_ceil(8);
        // TM = 255 MOD 2^(8 + T1 - 8*T8)
        let tm = (0xffu32 >> (8 * t8 - effective_bits)) as u8;
        let mut l = ct::Secret::new([0u8; 128]);
        l[..t].copy_from_slice(key);
        for i in t..128 {
            l[i] = sbox::lookup8(&PITABLE, l[i - 1].wrapping_add(l[i - t]));
        }
        l[128 - t8] = sbox::lookup8(&PITABLE, l[128 - t8] & tm);
        for i in (0..128 - t8).rev() {
            l[i] = sbox::lookup8(&PITABLE, l[i + 1] ^ l[i + t8]);
        }
        let mut k = ct::Secret::new(Box::new([0u32; 64]));
        for (w, pair) in k.iter_mut().zip(l.chunks_exact(2)) {
            *w = u32::from(pair[0]) | (u32::from(pair[1]) << 8);
        }
        Ok(Self { k })
    }

    fn encrypt(&self, block: &mut [u8; 8]) {
        let mut r = [0u16; 4];
        for (w, c) in r.iter_mut().zip(block.chunks_exact(2)) {
            *w = u16::from_le_bytes([c[0], c[1]]);
        }
        let mut j = 0;
        for round in 0..16 {
            for i in 0..4 {
                let v = r[i]
                    .wrapping_add(self.k[j] as u16)
                    .wrapping_add(r[(i + 3) % 4] & r[(i + 2) % 4])
                    .wrapping_add(!r[(i + 3) % 4] & r[(i + 1) % 4]);
                j += 1;
                r[i] = v.rotate_left(S[i]);
            }
            if round == 4 || round == 10 {
                for i in 0..4 {
                    r[i] = r[i].wrapping_add(key_word(&self.k, r[(i + 3) % 4]));
                }
            }
        }
        for (c, w) in block.chunks_exact_mut(2).zip(r) {
            c.copy_from_slice(&w.to_le_bytes());
        }
        r = [0; 4];
        core::hint::black_box(&r);
    }

    fn decrypt(&self, block: &mut [u8; 8]) {
        let mut r = [0u16; 4];
        for (w, c) in r.iter_mut().zip(block.chunks_exact(2)) {
            *w = u16::from_le_bytes([c[0], c[1]]);
        }
        let mut j = 64;
        for round in 0..16 {
            for i in (0..4).rev() {
                j -= 1;
                let v = r[i].rotate_right(S[i]);
                r[i] = v
                    .wrapping_sub(self.k[j] as u16)
                    .wrapping_sub(r[(i + 3) % 4] & r[(i + 2) % 4])
                    .wrapping_sub(!r[(i + 3) % 4] & r[(i + 1) % 4]);
            }
            if round == 4 || round == 10 {
                for i in (0..4).rev() {
                    r[i] = r[i].wrapping_sub(key_word(&self.k, r[(i + 3) % 4]));
                }
            }
        }
        for (c, w) in block.chunks_exact_mut(2).zip(r) {
            c.copy_from_slice(&w.to_le_bytes());
        }
        r = [0; 4];
        core::hint::black_box(&r);
    }
}

impl Rc2 {
    /// [`Rc2::new`] after the rules of `policy`: the algorithm must be allowed (`Alg::Rc2`).
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] for a refusal; otherwise as [`Rc2::new`].
    pub fn new_under_policy(
        key: &[u8],
        effective_bits: usize,
        policy: &crate::policy::Policy,
    ) -> Result<Self, Error> {
        policy.check_alg(crate::policy::Alg::Rc2)?;
        Self::new(key, effective_bits)
    }
}

impl BlockCipher for Rc2 {
    const BLOCK_LEN: usize = BLOCK_LEN;
    type Block = [u8; 8];

    fn encrypt_blocks(&self, blocks: &mut [[u8; 8]]) {
        #[cfg(feature = "fips-mode")]
        crate::fips::forbid(NOT_APPROVED);
        for b in blocks {
            self.encrypt(b);
        }
    }

    fn decrypt_blocks(&self, blocks: &mut [[u8; 8]]) {
        #[cfg(feature = "fips-mode")]
        crate::fips::forbid(NOT_APPROVED);
        for b in blocks {
            self.decrypt(b);
        }
    }

    fn mode_gate(&self, decrypt: bool) -> Result<(), Error> {
        let _ = decrypt;
        #[cfg(feature = "fips-mode")]
        crate::fips::restrict(false, NOT_APPROVED)?;
        Ok(())
    }
}
