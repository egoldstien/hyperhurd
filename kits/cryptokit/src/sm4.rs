//! SM4 (GB/T 32907-2016, GM/T 0002-2012, ISO/IEC 18033-3:2010/Amd 1), the Chinese 128-bit block cipher with a 128-bit key and
//! 32 rounds of an unbalanced Feistel network.
//!
//! SM4 is the cipher of the `ShangMi` TLS 1.3 suites (RFC 8998 section 3.5: `AEAD_SM4_GCM` and `AEAD_SM4_CCM`), of the
//! SM2 public-key encryption's relatives, of WAPI and of Chinese disk and file formats. The type implements
//! [`BlockCipher`], so `ecb`, `cbc`, `ctr`, `cmac`, `ccm`, `gcm`, `ocb`, `xts` and the other modes of this crate run over
//! it (RFC 8998's GCM and CCM are `Gcm::<Sm4>` and `Ccm::<Sm4>`, see `tests/sm4.rs`). A deployment's refusal is `Alg::Sm4`
//! of [`crate::policy`].
//!
//! **Evidence.** The standard is not among the served documents. The vectors of RFC 8998 appendix A (SM4-GCM and SM4-CCM
//! with the key `0123456789ABCDEFFEDCBA9876543210`) are served and **published**: they run the cipher through 80 and 64
//! octets of plaintext, so they cover every S-box entry the key and data reach but not all 256; the S-box, `FK` and `CK`
//! are therefore also held to an **oracle**: OpenSSL 3.5 `SM4-ECB` (`tests/data/sm4_oracle.tsv`, made by
//! `tests/data/new_algos_oracle.py`) over every one of the 256 S-box inputs (a key and block per input, found by the generator)
//! and 2000 random keys and blocks. The S-box was typed from the standard as remembered and then checked entry by entry
//! against the oracle, not read from a served document.
//!
//! # Constant time
//!
//! The S-box is a table indexed by a secret octet. Every lookup scans the whole table and selects by mask
//! (`crate::sbox`), so no address depends on the key or the data; it costs 256 comparisons per octet and SM4 is slow as a
//! result (`docs/notes/constant-time.md`). The round keys are held boxed and wiped on drop.
//!
//! # FIPS mode
//!
//! SM4 is not an approved algorithm: in the `fips-mode` feature the key is refused.

#![allow(
    clippy::many_single_char_names,
    clippy::cast_possible_truncation,
    reason = "the names of the standard (X, rk, T, L, B) and 8- and 32-bit word splits"
)]

use crate::{blockcipher::BlockCipher, ct, error::Error, sbox};
use alloc::boxed::Box;

/// The block length in octets.
pub const BLOCK_LEN: usize = 16;

/// The key length in octets.
pub const KEY_LEN: usize = 16;

/// The S-box.
const SBOX: [u8; 256] = [
    0xd6, 0x90, 0xe9, 0xfe, 0xcc, 0xe1, 0x3d, 0xb7, 0x16, 0xb6, 0x14, 0xc2, 0x28, 0xfb, 0x2c, 0x05,
    0x2b, 0x67, 0x9a, 0x76, 0x2a, 0xbe, 0x04, 0xc3, 0xaa, 0x44, 0x13, 0x26, 0x49, 0x86, 0x06, 0x99,
    0x9c, 0x42, 0x50, 0xf4, 0x91, 0xef, 0x98, 0x7a, 0x33, 0x54, 0x0b, 0x43, 0xed, 0xcf, 0xac, 0x62,
    0xe4, 0xb3, 0x1c, 0xa9, 0xc9, 0x08, 0xe8, 0x95, 0x80, 0xdf, 0x94, 0xfa, 0x75, 0x8f, 0x3f, 0xa6,
    0x47, 0x07, 0xa7, 0xfc, 0xf3, 0x73, 0x17, 0xba, 0x83, 0x59, 0x3c, 0x19, 0xe6, 0x85, 0x4f, 0xa8,
    0x68, 0x6b, 0x81, 0xb2, 0x71, 0x64, 0xda, 0x8b, 0xf8, 0xeb, 0x0f, 0x4b, 0x70, 0x56, 0x9d, 0x35,
    0x1e, 0x24, 0x0e, 0x5e, 0x63, 0x58, 0xd1, 0xa2, 0x25, 0x22, 0x7c, 0x3b, 0x01, 0x21, 0x78, 0x87,
    0xd4, 0x00, 0x46, 0x57, 0x9f, 0xd3, 0x27, 0x52, 0x4c, 0x36, 0x02, 0xe7, 0xa0, 0xc4, 0xc8, 0x9e,
    0xea, 0xbf, 0x8a, 0xd2, 0x40, 0xc7, 0x38, 0xb5, 0xa3, 0xf7, 0xf2, 0xce, 0xf9, 0x61, 0x15, 0xa1,
    0xe0, 0xae, 0x5d, 0xa4, 0x9b, 0x34, 0x1a, 0x55, 0xad, 0x93, 0x32, 0x30, 0xf5, 0x8c, 0xb1, 0xe3,
    0x1d, 0xf6, 0xe2, 0x2e, 0x82, 0x66, 0xca, 0x60, 0xc0, 0x29, 0x23, 0xab, 0x0d, 0x53, 0x4e, 0x6f,
    0xd5, 0xdb, 0x37, 0x45, 0xde, 0xfd, 0x8e, 0x2f, 0x03, 0xff, 0x6a, 0x72, 0x6d, 0x6c, 0x5b, 0x51,
    0x8d, 0x1b, 0xaf, 0x92, 0xbb, 0xdd, 0xbc, 0x7f, 0x11, 0xd9, 0x5c, 0x41, 0x1f, 0x10, 0x5a, 0xd8,
    0x0a, 0xc1, 0x31, 0x88, 0xa5, 0xcd, 0x7b, 0xbd, 0x2d, 0x74, 0xd0, 0x12, 0xb8, 0xe5, 0xb4, 0xb0,
    0x89, 0x69, 0x97, 0x4a, 0x0c, 0x96, 0x77, 0x7e, 0x65, 0xb9, 0xf1, 0x09, 0xc5, 0x6e, 0xc6, 0x84,
    0x18, 0xf0, 0x7d, 0xec, 0x3a, 0xdc, 0x4d, 0x20, 0x79, 0xee, 0x5f, 0x3e, 0xd7, 0xcb, 0x39, 0x48,
];

/// The system parameter `FK`.
const FK: [u32; 4] = [0xa3b1_bac6, 0x56aa_3350, 0x677d_9197, 0xb270_22dc];

/// The fixed parameter `CK_i`: the octets `(4i + j) * 7 mod 256`, `j` = 0 to 3.
const fn ck(i: usize) -> u32 {
    const fn b(i: usize, j: usize) -> u32 {
        ((4 * i + j) * 7 % 256) as u32
    }
    (b(i, 0) << 24) | (b(i, 1) << 16) | (b(i, 2) << 8) | b(i, 3)
}

/// `tau` (the S-box on each octet of a word).
fn tau(x: u32) -> u32 {
    let [a, b, c, d] = x.to_be_bytes();
    u32::from_be_bytes([
        sbox::lookup8(&SBOX, a),
        sbox::lookup8(&SBOX, b),
        sbox::lookup8(&SBOX, c),
        sbox::lookup8(&SBOX, d),
    ])
}

/// `T = L . tau` of the round function.
fn t(x: u32) -> u32 {
    let b = tau(x);
    b ^ b.rotate_left(2) ^ b.rotate_left(10) ^ b.rotate_left(18) ^ b.rotate_left(24)
}

/// `T' = L' . tau` of the key schedule.
fn t_key(x: u32) -> u32 {
    let b = tau(x);
    b ^ b.rotate_left(13) ^ b.rotate_left(23)
}

/// SM4 with a key set.
pub struct Sm4 {
    /// The round keys `rk_0` to `rk_31`, boxed and wiped on drop.
    rk: ct::Secret<Box<[u32; 32]>>,
}

impl core::fmt::Debug for Sm4 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Sm4{ key: <redacted> }")
    }
}

#[cfg(feature = "fips-mode")]
const NOT_APPROVED: &str = "FIPS mode: SM4 is not an approved algorithm (SP 800-131A Rev. 2)";

impl Sm4 {
    /// Sets the key from 16 octets.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] unless `key` is 16 octets; [`Error::Fips`] in the FIPS mode.
    pub fn new(key: &[u8]) -> Result<Self, Error> {
        #[cfg(feature = "fips-mode")]
        crate::fips::restrict(false, NOT_APPROVED)?;
        let key: &[u8; 16] = key
            .try_into()
            .map_err(|_| Error::Invalid("SM4 key length"))?;
        let mut k = ct::Secret::new([0u32; 36]);
        for i in 0..4 {
            k[i] = u32::from_be_bytes([key[4 * i], key[4 * i + 1], key[4 * i + 2], key[4 * i + 3]])
                ^ FK[i];
        }
        let mut rk = ct::Secret::new(Box::new([0u32; 32]));
        for i in 0..32 {
            k[i + 4] = k[i] ^ t_key(k[i + 1] ^ k[i + 2] ^ k[i + 3] ^ ck(i));
            rk[i] = k[i + 4];
        }
        Ok(Self { rk })
    }

    /// [`Sm4::new`] after the rules of `policy`: the algorithm must be allowed (`Alg::Sm4`).
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] for a refusal; otherwise as [`Sm4::new`].
    pub fn new_under_policy(key: &[u8], policy: &crate::policy::Policy) -> Result<Self, Error> {
        policy.check_alg(crate::policy::Alg::Sm4)?;
        Self::new(key)
    }

    fn crypt(&self, block: &mut [u8; 16], decrypt: bool) {
        let mut x = ct::Secret::new([0u32; 36]);
        for i in 0..4 {
            x[i] = u32::from_be_bytes([
                block[4 * i],
                block[4 * i + 1],
                block[4 * i + 2],
                block[4 * i + 3],
            ]);
        }
        for i in 0..32 {
            let k = if decrypt { self.rk[31 - i] } else { self.rk[i] };
            x[i + 4] = x[i] ^ t(x[i + 1] ^ x[i + 2] ^ x[i + 3] ^ k);
        }
        // the reverse transformation R: (X35, X34, X33, X32)
        for i in 0..4 {
            block[4 * i..4 * i + 4].copy_from_slice(&x[35 - i].to_be_bytes());
        }
    }
}

impl BlockCipher for Sm4 {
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

    fn hex16(s: &str) -> [u8; 16] {
        let mut o = [0u8; 16];
        for (i, c) in o.iter_mut().enumerate() {
            *c = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
        }
        o
    }

    /// The example of the standard (GB/T 32907 appendix A.1: key = plaintext = `0123456789abcdeffedcba9876543210`) **as
    /// recalled**; it agrees with the oracle and with the first block of RFC 8998 appendix A through `tests/sm4.rs`.
    #[test]
    fn recalled_example_and_decryption() {
        let k = hex16("0123456789abcdeffedcba9876543210");
        let c = Sm4::new(&k).unwrap();
        let mut b = k;
        c.encrypt_blocks(core::slice::from_mut(&mut b));
        assert_eq!(b, hex16("681edf34d206965e86b3e94f536e4246"));
        c.decrypt_blocks(core::slice::from_mut(&mut b));
        assert_eq!(b, k);
    }

    #[test]
    fn the_sbox_is_a_permutation_and_ck_starts_as_the_standard() {
        let mut seen = [false; 256];
        for &v in &SBOX {
            seen[usize::from(v)] = true;
        }
        assert!(seen.iter().all(|&s| s));
        assert_eq!(ck(0), 0x0007_0e15);
        assert_eq!(ck(31), 0x646b_7279);
    }

    #[test]
    fn a_bad_key_is_refused() {
        assert!(Sm4::new(&[0u8; 15]).is_err());
        assert!(Sm4::new(&[0u8; 17]).is_err());
    }
}
