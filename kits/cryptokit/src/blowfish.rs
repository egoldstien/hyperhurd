//! Blowfish (Schneier, 1994): the 64-bit Feistel cipher with a key of 32 to 448 bits, **legacy**: in `full`, never in
//! `default`.
//!
//! It is the `blowfish-cbc` (128-bit key, RFC 4253 section 6.3) and `blowfish-ctr` (256-bit key, RFC 4344 section 4) of SSH,
//! the cipher of `bcrypt` and of OpenSSH's `bcrypt_pbkdf` (`crate::bcrypt_pbkdf`, which uses the key schedule below in
//! the unusual form its definition needs), and of old PKCS and PGP data. Every key length of 4 to 56 octets is built. The
//! type implements [`BlockCipher`] with 8-octet blocks, so `cbc`, `ctr`, `ecb`, `cfb` and `ofb` run over it. A deployment's
//! refusal is `Alg::Blowfish` of [`crate::policy`].
//!
//! # What was read
//!
//! RFC 4253 section 6.3 and RFC 4344 section 4 (read through `primarysource`) give only the SSH names and key sizes. **The
//! algorithm itself is in no served source**: Schneier's description is a book chapter. The structure (16 rounds, `P`
//! and `S` as 18 and 4x256 words, `F(x) = ((S0[a] + S1[b]) ^ S2[c]) + S3[d]`) is the author's knowledge of the cipher, and
//! the 1042 constant words are **computed, not transcribed**: they are the first hexadecimal words of the fractional part
//! of pi, produced by `tests/data/blowfish_pi.py` with Machin's formula in integers. What proves the code is
//! `tests/data/ssh_ciphers.tsv`: ECB, CBC and SDCTR rows for every key length of 4 to 56 octets, made with two independent
//! implementations (OpenSSL 3.5.6 and `pycryptodome` 4.5, in agreement) by `tests/data/ssh_ciphers_oracle.py`. They are oracle data,
//! not published vectors, and not a source of constants.
//!
//! # Constant time: **not**
//!
//! Every round indexes four 256-word tables by octets of the data, and the key schedule does so by octets of key-derived
//! data; the tables themselves are the key schedule's output. On a CPU with a data cache the access pattern depends on the
//! block and the key, and a cache-timing observer on the same core can learn it. This module does **not** scan the tables
//! as `camellia` and `cast128` do: a scan costs 256 reads per lookup, 64 lookups per block and 521 blocks per key
//! schedule, which would put the 16 iterations of `bcrypt_pbkdf` (some 1.1 million blocks) at tens of seconds, and bcrypt is
//! defined by those data-dependent accesses. It makes no constant-time claim (`docs/notes/constant-time.md`). The table is
//! wiped on drop ([`crate::ct`]), best effort. Use AES or ChaCha20 where the observer can share the machine.
//!
//! # FIPS mode
//!
//! Blowfish is not approved: in the `fips-mode` feature [`Blowfish::new`] returns [`Error::Fips`] and a cipher keyed
//! before the mode was entered panics when it is used.

#![allow(
    clippy::doc_markdown,
    clippy::many_single_char_names,
    clippy::cast_possible_truncation,
    reason = "algorithm and standard names (ChaCha20, OpenSSH, bcrypt_pbkdf) are prose, and the specifications' own names (x, a, b, c, d, l, r) and word splits"
)]

use crate::blowfish_tables::INIT;
use crate::{blockcipher::BlockCipher, ct, error::Error};
use alloc::boxed::Box;

/// The block length in octets.
pub const BLOCK_LEN: usize = 8;
/// The shortest key, in octets (32 bits).
pub const MIN_KEY_LEN: usize = 4;
/// The longest key, in octets (448 bits).
pub const MAX_KEY_LEN: usize = 56;

const ROUNDS: usize = 16;
/// Words of the state: the P-array (18) and the four S-boxes (4 x 256).
const WORDS: usize = 18 + 4 * 256;

#[cfg(feature = "fips-mode")]
const NOT_APPROVED: &str = "FIPS mode: Blowfish is not an approved algorithm (SP 800-131A Rev. 2)";

/// Blowfish with a key set: `P` in words 0 to 17 and `S0..S3` after them, boxed and wiped on drop.
pub struct Blowfish {
    st: ct::Secret<Box<[u32; WORDS]>>,
}

impl core::fmt::Debug for Blowfish {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Blowfish{ key: <redacted> }")
    }
}

/// The next four octets of `data`, cyclically, as a big-endian word (`j` is the position in `data`).
fn stream_word(data: &[u8], j: &mut usize) -> u32 {
    let mut w = 0u32;
    for _ in 0..4 {
        w = (w << 8) | u32::from(data[*j]);
        *j = (*j + 1) % data.len();
    }
    w
}

/// The round function.
#[inline]
fn f(st: &[u32; WORDS], x: u32) -> u32 {
    let a = st[18 + (x >> 24) as usize];
    let b = st[18 + 256 + ((x >> 16) & 0xff) as usize];
    let c = st[18 + 512 + ((x >> 8) & 0xff) as usize];
    let d = st[18 + 768 + (x & 0xff) as usize];
    (a.wrapping_add(b) ^ c).wrapping_add(d)
}

/// Encrypts the halves `(l, r)`.
#[inline]
fn encipher(st: &[u32; WORDS], mut l: u32, mut r: u32) -> (u32, u32) {
    for i in 0..ROUNDS / 2 {
        l ^= st[2 * i];
        r ^= f(st, l);
        r ^= st[2 * i + 1];
        l ^= f(st, r);
    }
    (r ^ st[ROUNDS + 1], l ^ st[ROUNDS])
}

/// Decrypts the halves `(l, r)`: the encryption with the P-array in reverse.
#[inline]
fn decipher(st: &[u32; WORDS], mut l: u32, mut r: u32) -> (u32, u32) {
    for i in 0..ROUNDS / 2 {
        l ^= st[ROUNDS + 1 - 2 * i];
        r ^= f(st, l);
        r ^= st[ROUNDS - 2 * i];
        l ^= f(st, r);
    }
    (r ^ st[0], l ^ st[1])
}

/// The key expansion of Blowfish, with the `data` (salt) XORed into the running block when there is one: with `None` it is
/// the standard key schedule, with `Some(salt)` the `Blowfish_expandstate` of the bcrypt definition.
fn expand(st: &mut [u32; WORDS], data: Option<&[u8]>, key: &[u8]) {
    let mut j = 0;
    for p in &mut st[..18] {
        *p ^= stream_word(key, &mut j);
    }
    j = 0;
    let (mut l, mut r) = (0u32, 0u32);
    for i in (0..WORDS).step_by(2) {
        // the P-array pairs first, then the S-box words in order: one run of 521 encryptions
        if let Some(d) = data {
            l ^= stream_word(d, &mut j);
            r ^= stream_word(d, &mut j);
        }
        (l, r) = encipher(st, l, r);
        st[i] = l;
        st[i + 1] = r;
    }
    l = 0;
    r = 0;
    core::hint::black_box((&l, &r));
}

impl Blowfish {
    /// Sets the key: 4 to 56 octets (32 to 448 bits).
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] unless `key` is 4 to 56 octets; [`Error::Fips`] in the FIPS mode.
    pub fn new(key: &[u8]) -> Result<Self, Error> {
        #[cfg(feature = "fips-mode")]
        crate::fips::restrict(false, NOT_APPROVED)?;
        if !(MIN_KEY_LEN..=MAX_KEY_LEN).contains(&key.len()) {
            return Err(Error::Invalid("Blowfish key length"));
        }
        Ok(Self::with_key(key))
    }

    /// [`Blowfish::new`] after the rules of `policy`: the algorithm must be allowed (`Alg::Blowfish`).
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] for a refusal; otherwise as [`Blowfish::new`].
    pub fn new_under_policy(key: &[u8], policy: &crate::policy::Policy) -> Result<Self, Error> {
        policy.check_alg(crate::policy::Alg::Blowfish)?;
        Self::new(key)
    }

    /// The standard key schedule over a key of any non-zero length (the bcrypt hash uses 64 octets).
    fn with_key(key: &[u8]) -> Self {
        let mut st = ct::Secret::new(Box::new(INIT));
        expand(&mut st, None, key);
        Self { st }
    }

    /// The state of `Blowfish_expandstate(salt, key)`: the initial constants, then the salted expansion. Both are non-empty.
    pub(crate) fn salted(salt: &[u8], key: &[u8]) -> Self {
        let mut st = ct::Secret::new(Box::new(INIT));
        expand(&mut st, Some(salt), key);
        Self { st }
    }

    /// `Blowfish_expand0state(key)`: the standard expansion of the current state.
    pub(crate) fn expand0(&mut self, key: &[u8]) {
        expand(&mut self.st, None, key);
    }

    /// Encrypts a block given as two words, as the bcrypt hash does.
    pub(crate) fn encrypt_words(&self, l: u32, r: u32) -> (u32, u32) {
        encipher(&self.st, l, r)
    }

    fn crypt(&self, block: &mut [u8; 8], decrypt: bool) {
        let l = u32::from_be_bytes([block[0], block[1], block[2], block[3]]);
        let r = u32::from_be_bytes([block[4], block[5], block[6], block[7]]);
        let (l, r) = if decrypt {
            decipher(&self.st, l, r)
        } else {
            encipher(&self.st, l, r)
        };
        block[..4].copy_from_slice(&l.to_be_bytes());
        block[4..].copy_from_slice(&r.to_be_bytes());
    }
}

impl BlockCipher for Blowfish {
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
        let c = Blowfish::new(&[0x42; 16]).unwrap();
        let before = ct::observe::nonzero_drops();
        drop(c);
        assert_eq!(ct::observe::nonzero_drops() - before, 1);
    }
}
