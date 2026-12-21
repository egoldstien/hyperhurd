//! RC5-32/R/b (RFC 2040 sections 3 to 6): the 64-bit block RC5 with 0 to 255 rounds and a key of 1 to 255 octets,
//! **legacy**: in `full`, never in `default`.
//!
//! It is the RC5 of the RC5-CBC and RC5-CBC-Pad algorithm identifiers of RFC 2040 (S/MIME, CMS). The type implements
//! [`BlockCipher`] with 8-octet blocks, so [`crate::cbc`] and the other modes run over it; the padding of RC5-CBC-Pad and
//! the ciphertext stealing of RC5-CTS are the protocol's. Not built, because the served text carries no test vector for
//! them: the 128-bit-block variant (`W = 64`, constants `P64` and `Q64` are given in section 5.1) and the 16-bit word one
//! (`W = 16`). A key of zero octets is refused: the key-expansion code of section 5.5 takes `j = (j + 1) % LL` with
//! `LL = 0` and is undefined there. A deployment's refusal is `Alg::Rc5` of [`crate::policy`].
//!
//! # Constant time
//!
//! RC5 has no table indexed by data: it is additions, XORs and rotations by amounts taken from the data (a shift count in a
//! rotate instruction, not an address). The number of rounds and the key length are public parameters and fix every loop
//! count. See `docs/notes/constant-time.md`.
//!
//! # FIPS mode
//!
//! RC5 is not approved: in the `fips-mode` feature the key is refused.

#![allow(
    clippy::many_single_char_names,
    clippy::cast_possible_truncation,
    clippy::doc_markdown,
    clippy::similar_names,
    clippy::too_many_lines,
    reason = "the specifications' own names (L, R, K, S, x0..x15, a_1, a_0) and 8-, 16-, 32- and 64-bit word splits of the algorithms"
)]

use crate::{blockcipher::BlockCipher, ct, error::Error};
use alloc::boxed::Box;

/// The block length in octets.
pub const BLOCK_LEN: usize = 8;

/// `P32` of RFC 2040 section 5.1.
const P32: u32 = 0xb7e1_5163;
/// `Q32` of RFC 2040 section 5.1.
const Q32: u32 = 0x9e37_79b9;

/// Words of the largest expanded key table, `2 * (255 + 1)`.
const MAX_T: usize = 512;

/// RC5-32 with a key set.
pub struct Rc5 {
    /// The expanded key table `S[0..T]` (the words after `T` are zero), boxed and wiped on drop.
    s: ct::Secret<Box<[u32; MAX_T]>>,
    /// `R`, 0 to 255.
    rounds: usize,
}

impl core::fmt::Debug for Rc5 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Rc5{ key: <redacted> }")
    }
}

#[cfg(feature = "fips-mode")]
const NOT_APPROVED: &str = "FIPS mode: RC5 is not an approved algorithm (SP 800-131A Rev. 2)";

impl Rc5 {
    /// Expands `key` (1 to 255 octets) for `rounds` rounds (0 to 255, RFC 2040 section 3).
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] unless `key` is 1 to 255 octets and `rounds` at most 255; [`Error::Fips`] in the FIPS mode.
    pub fn new(key: &[u8], rounds: usize) -> Result<Self, Error> {
        #[cfg(feature = "fips-mode")]
        crate::fips::restrict(false, NOT_APPROVED)?;
        if !(1..=255).contains(&key.len()) {
            return Err(Error::Invalid("RC5 key length"));
        }
        if rounds > 255 {
            return Err(Error::Invalid("RC5 round count"));
        }
        let t = 2 * (rounds + 1);
        let ll = key.len().div_ceil(4);
        // 5.3: the key as little-endian words
        let mut l = ct::Secret::new([0u32; 64]);
        for (i, &b) in key.iter().enumerate() {
            l[i / 4] = l[i / 4].wrapping_add(u32::from(b) << (8 * (i % 4)));
        }
        // 5.4: S[i] = i * Q + P
        let mut s = ct::Secret::new(Box::new([0u32; MAX_T]));
        s[0] = P32;
        for i in 1..t {
            s[i] = s[i - 1].wrapping_add(Q32);
        }
        // 5.5: mix in the key
        let (mut i, mut j) = (0, 0);
        let (mut a, mut b) = (0u32, 0u32);
        for _ in 0..3 * ll.max(t) {
            a = s[i].wrapping_add(a).wrapping_add(b).rotate_left(3);
            s[i] = a;
            let ab = a.wrapping_add(b);
            b = l[j].wrapping_add(ab).rotate_left(ab & 31);
            l[j] = b;
            i = (i + 1) % t;
            j = (j + 1) % ll;
        }
        a = 0;
        b = 0;
        core::hint::black_box((&a, &b));
        Ok(Self { s, rounds })
    }

    fn encrypt(&self, block: &mut [u8; 8]) {
        let mut a =
            u32::from_le_bytes([block[0], block[1], block[2], block[3]]).wrapping_add(self.s[0]);
        let mut b =
            u32::from_le_bytes([block[4], block[5], block[6], block[7]]).wrapping_add(self.s[1]);
        for i in 1..=self.rounds {
            a = (a ^ b).rotate_left(b & 31).wrapping_add(self.s[2 * i]);
            b = (b ^ a).rotate_left(a & 31).wrapping_add(self.s[2 * i + 1]);
        }
        block[..4].copy_from_slice(&a.to_le_bytes());
        block[4..].copy_from_slice(&b.to_le_bytes());
        a = 0;
        b = 0;
        core::hint::black_box((&a, &b));
    }

    fn decrypt(&self, block: &mut [u8; 8]) {
        let mut a = u32::from_le_bytes([block[0], block[1], block[2], block[3]]);
        let mut b = u32::from_le_bytes([block[4], block[5], block[6], block[7]]);
        for i in (1..=self.rounds).rev() {
            b = b.wrapping_sub(self.s[2 * i + 1]).rotate_right(a & 31) ^ a;
            a = a.wrapping_sub(self.s[2 * i]).rotate_right(b & 31) ^ b;
        }
        b = b.wrapping_sub(self.s[1]);
        a = a.wrapping_sub(self.s[0]);
        block[..4].copy_from_slice(&a.to_le_bytes());
        block[4..].copy_from_slice(&b.to_le_bytes());
        a = 0;
        b = 0;
        core::hint::black_box((&a, &b));
    }
}

impl Rc5 {
    /// [`Rc5::new`] after the rules of `policy`: the algorithm must be allowed (`Alg::Rc5`).
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] for a refusal; otherwise as [`Rc5::new`].
    pub fn new_under_policy(
        key: &[u8],
        rounds: usize,
        policy: &crate::policy::Policy,
    ) -> Result<Self, Error> {
        policy.check_alg(crate::policy::Alg::Rc5)?;
        Self::new(key, rounds)
    }
}

impl BlockCipher for Rc5 {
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
