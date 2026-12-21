//! Ascon (NIST SP 800-232): the permutations `Ascon-p[8]` and `Ascon-p[12]`, the AEAD `Ascon-AEAD128`, the hash
//! `Ascon-Hash256` and the extendable-output functions `Ascon-XOF128` and `Ascon-CXOF128`. In the TLS cipher suite
//! registry `TLS_AES_128_CCM_ASCONHASH256` (0x00,0x71) cites SP 800-232 (the suite itself is the protocol's business).
//!
//! # Conventions of the text
//!
//! Appendix A of SP 800-232: the state is five 64-bit words `S_0 .. S_4` and a byte string is loaded into them little
//! endian (the first eight octets are `S_0`); the initial values and the round constants are integers in the hexadecimal
//! form of Tables 5 and 14. Messages, associated data and customization strings are octet strings here (the text allows
//! any number of bits; no protocol uses a fraction of an octet), so an output length is in octets and the truncation of
//! a tag (section 4.2.1, the leftmost bits) is of whole octets.
//!
//! # Parameters accepted
//!
//! * `Ascon-AEAD128`: a 16-octet key and nonce, any associated data and message, a tag of 1 to 16 octets (the leftmost
//!   octets of the 128-bit tag, section 4.2.1), and optionally the nonce-masking option of section 4.2.2 (a 32-octet key
//!   `K1 || K2`: the nonce is XORed with `K2` and `K1` is the key). Requirement R4 asks for at least 32 bits and a risk
//!   analysis below 64; R5 and R6 limit the failures and the data per key (`2^54` octets). Those are the caller's and a
//!   [`crate::policy::Policy`] floor (`aead_min_tag_len`) applied by [`AsconAead128::new_under_policy`].
//! * `Ascon-Hash256`: a message of any length, 32 octets out. `Ascon-XOF128`: any output length, in any number of
//!   calls. `Ascon-CXOF128`: a customization string of at most 2048 bits (256 octets, section 5.3) and the same.
//!
//! # Evidence
//!
//! SP 800-232 has no example input and output: it points to the CAVP (not served). What this module is checked against
//! is the text: the S-box formula (equation 7) against its table (Table 6), the permutation `Ascon-p[12]` against the
//! three precomputed post-initialization states of Table 12 (which fix the initial values, the round constants, the
//! linear layer and the integer convention), and each algorithm against an independent bit-string transcription of
//! its pseudocode in the tests. The AEAD's byte order in the key, nonce and data is Appendix A's and is not checked against
//! a published vector.
//!
//! # Side channels
//!
//! The permutation is rotations, XORs and ANDs of 64-bit words: no table, no branch and no index depends on the state.
//! Lengths are public. The tag is compared with [`crate::ct::eq`]. The state, the key copies and the buffered input of a
//! sponge are held in wiping guards.

#![allow(
    clippy::cast_possible_truncation,
    clippy::many_single_char_names,
    clippy::doc_markdown,
    reason = "names follow the specification; the narrowing casts take a low half or a length that is below the type on purpose"
)]

use crate::aead::Aead;
use crate::ct;
use crate::error::Error;

/// The key of `Ascon-AEAD128`, and its nonce, in octets.
pub const KEY_LEN: usize = 16;
/// The nonce of `Ascon-AEAD128`, in octets.
pub const NONCE_LEN: usize = 16;
/// The full tag of `Ascon-AEAD128`, in octets.
pub const TAG_LEN: usize = 16;
/// The digest of `Ascon-Hash256`, in octets.
pub const HASH_LEN: usize = 32;
/// The longest customization string of `Ascon-CXOF128`: 2048 bits (SP 800-232 section 5.3).
pub const MAX_CUSTOM_LEN: usize = 256;

/// Initial values (SP 800-232 Table 14).
const IV_AEAD128: u64 = 0x0000_1000_808c_0001;
const IV_HASH256: u64 = 0x0000_0801_00cc_0002;
const IV_XOF128: u64 = 0x0000_0800_00cc_0003;
const IV_CXOF128: u64 = 0x0000_0800_00cc_0004;

/// `const_0 .. const_15` of SP 800-232 Table 5.
const CONST: [u64; 16] = [
    0x3c, 0x2d, 0x1e, 0x0f, 0xf0, 0xe1, 0xd2, 0xc3, 0xb4, 0xa5, 0x96, 0x87, 0x78, 0x69, 0x5a, 0x4b,
];

/// The five-word state.
type State = [u64; 5];

/// The 5-bit S-box on the five words, bit slice by bit slice (SP 800-232 equation 7).
#[inline]
fn sbox(x: &State) -> State {
    let [x0, x1, x2, x3, x4] = *x;
    [
        (x4 & x1) ^ x3 ^ (x2 & x1) ^ x2 ^ (x1 & x0) ^ x1 ^ x0,
        x4 ^ (x3 & x2) ^ (x3 & x1) ^ x3 ^ (x2 & x1) ^ x2 ^ x1 ^ x0,
        (x4 & x3) ^ x4 ^ x2 ^ x1 ^ u64::MAX,
        (x4 & x0) ^ x4 ^ (x3 & x0) ^ x3 ^ x2 ^ x1 ^ x0,
        (x4 & x1) ^ x4 ^ x3 ^ (x1 & x0) ^ x1,
    ]
}

/// `Ascon-p[rounds]` (section 3) for `rounds` of 1 to 16: constant addition (section 3.2: the constants of the last
/// `rounds` entries of Table 5), substitution (3.3), linear diffusion (3.4, equations 8 to 12).
fn permute(s: &mut State, rounds: usize) {
    for r in 0..rounds {
        s[2] ^= CONST[16 - rounds + r];
        let y = sbox(s);
        s[0] = y[0] ^ y[0].rotate_right(19) ^ y[0].rotate_right(28);
        s[1] = y[1] ^ y[1].rotate_right(61) ^ y[1].rotate_right(39);
        s[2] = y[2] ^ y[2].rotate_right(1) ^ y[2].rotate_right(6);
        s[3] = y[3] ^ y[3].rotate_right(10) ^ y[3].rotate_right(17);
        s[4] = y[4] ^ y[4].rotate_right(7) ^ y[4].rotate_right(41);
    }
}

fn load(b: &[u8]) -> u64 {
    let mut w = [0u8; 8];
    w.copy_from_slice(b);
    u64::from_le_bytes(w)
}

/// The state after `Ascon-p[12](iv || 0^256)`: the initialization of the hash and the XOFs.
fn init_sponge(iv: u64) -> ct::Secret<State> {
    let mut s = ct::Secret::new([iv, 0, 0, 0, 0]);
    permute(&mut s, 12);
    s
}

/// A sponge of rate 64 bits (the hash and the XOFs): absorbing with buffering, then squeezing.
struct Sponge {
    s: ct::Secret<State>,
    buf: ct::Secret<[u8; 8]>,
    filled: usize,
}

impl Sponge {
    fn new(iv: u64) -> Self {
        Self {
            s: init_sponge(iv),
            buf: ct::Secret::new([0u8; 8]),
            filled: 0,
        }
    }

    /// Absorbs a whole block: `S[0:63] ^= block; Ascon-p[12]`.
    fn block(&mut self, block: u64) {
        self.s[0] ^= block;
        permute(&mut self.s, 12);
    }

    fn absorb(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            let take = (8 - self.filled).min(data.len());
            self.buf[self.filled..self.filled + take].copy_from_slice(&data[..take]);
            self.filled += take;
            data = &data[take..];
            if self.filled == 8 {
                let w = load(&*self.buf);
                self.block(w);
                self.filled = 0;
            }
        }
    }

    /// The padded last block `pad(M~, 64)` of the absorbed data, XORed in without a permutation (the squeezing
    /// begins with one).
    fn finish_absorbing(&mut self) {
        let mut last = [0u8; 8];
        last[..self.filled].copy_from_slice(&self.buf[..self.filled]);
        let mut w = ct::Secret::new([u64::from_le_bytes(last)]);
        w[0] ^= 1u64 << (8 * self.filled);
        self.s[0] ^= w[0];
        ct::zeroize(&mut last);
        ct::zeroize(&mut *self.buf);
        self.filled = 0;
    }
}

/// An `Ascon-XOF128` or `Ascon-CXOF128` computation that is squeezing ([`AsconXof128::finalize_xof`]).
///
/// Output comes in blocks of eight octets with `Ascon-p[12]` before the first and between blocks (SP 800-232
/// equations 69 to 72); any number of calls to [`AsconXofReader::squeeze`] gives the same stream as one call.
pub struct AsconXofReader {
    sponge: Sponge,
    /// Octets of the current output block already given: 8 means the next one needs the permutation first.
    used: usize,
}

impl core::fmt::Debug for AsconXofReader {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("AsconXofReader{ state: <redacted> }")
    }
}

impl AsconXofReader {
    fn new(mut sponge: Sponge) -> Self {
        sponge.finish_absorbing();
        Self { sponge, used: 8 }
    }

    /// Writes the next `out.len()` octets of the output.
    pub fn squeeze(&mut self, out: &mut [u8]) {
        for o in out {
            if self.used == 8 {
                // the first squeeze and every later block begin with Ascon-p[12]
                permute(&mut self.sponge.s, 12);
                self.used = 0;
            }
            *o = self.sponge.s[0].to_le_bytes()[self.used];
            self.used += 1;
        }
    }
}

/// `Ascon-Hash256` (SP 800-232 section 5.1): a 256-bit digest.
pub struct AsconHash256 {
    sponge: Sponge,
}

impl core::fmt::Debug for AsconHash256 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("AsconHash256{ state: <redacted> }")
    }
}

impl Default for AsconHash256 {
    fn default() -> Self {
        Self::new()
    }
}

impl AsconHash256 {
    /// A fresh hash state.
    ///
    /// # Panics
    ///
    /// In the FIPS mode, which has no known-answer self-test for Ascon (SP 800-232 gives no example to build one from).
    #[must_use]
    pub fn new() -> Self {
        #[cfg(feature = "fips-mode")]
        crate::fips::forbid(FIPS_WHY);
        Self {
            sponge: Sponge::new(IV_HASH256),
        }
    }

    /// Absorbs `data`.
    pub fn update(&mut self, data: &[u8]) {
        self.sponge.absorb(data);
    }

    /// The 32-octet digest.
    #[must_use]
    pub fn finalize(self) -> [u8; HASH_LEN] {
        let mut reader = AsconXofReader::new(self.sponge);
        let mut out = [0u8; HASH_LEN];
        reader.squeeze(&mut out);
        out
    }

    /// The digest of `data` in one call.
    #[must_use]
    pub fn digest(data: &[u8]) -> [u8; HASH_LEN] {
        let mut h = Self::new();
        h.update(data);
        h.finalize()
    }
}

/// `Ascon-XOF128` (SP 800-232 section 5.2).
pub struct AsconXof128 {
    sponge: Sponge,
}

impl core::fmt::Debug for AsconXof128 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("AsconXof128{ state: <redacted> }")
    }
}

impl Default for AsconXof128 {
    fn default() -> Self {
        Self::new()
    }
}

impl AsconXof128 {
    /// A fresh state.
    ///
    /// # Panics
    ///
    /// In the FIPS mode (see [`AsconHash256::new`]).
    #[must_use]
    pub fn new() -> Self {
        #[cfg(feature = "fips-mode")]
        crate::fips::forbid(FIPS_WHY);
        Self {
            sponge: Sponge::new(IV_XOF128),
        }
    }

    /// Absorbs `data`.
    pub fn update(&mut self, data: &[u8]) {
        self.sponge.absorb(data);
    }

    /// Ends the absorbing and returns the output stream.
    #[must_use]
    pub fn finalize_xof(self) -> AsconXofReader {
        AsconXofReader::new(self.sponge)
    }

    /// `out.len()` octets of the output for `data`, in one call.
    pub fn xof(data: &[u8], out: &mut [u8]) {
        let mut x = Self::new();
        x.update(data);
        x.finalize_xof().squeeze(out);
    }
}

/// `Ascon-CXOF128` (SP 800-232 section 5.3): the XOF with a customization string.
pub struct AsconCxof128 {
    sponge: Sponge,
}

impl core::fmt::Debug for AsconCxof128 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("AsconCxof128{ state: <redacted> }")
    }
}

impl AsconCxof128 {
    /// A fresh state for the customization string `custom`: its bit length as one block, then the string padded
    /// (Algorithm 7), each followed by `Ascon-p[12]`.
    ///
    /// # Errors
    ///
    /// [`Error::TooLong`] for a string of more than 256 octets (2048 bits, section 5.3).
    ///
    /// # Panics
    ///
    /// In the FIPS mode (see [`AsconHash256::new`]).
    pub fn new(custom: &[u8]) -> Result<Self, Error> {
        #[cfg(feature = "fips-mode")]
        crate::fips::forbid(FIPS_WHY);
        if custom.len() > MAX_CUSTOM_LEN {
            return Err(Error::TooLong(
                "Ascon-CXOF128 customization string over 2048 bits",
            ));
        }
        let mut sponge = Sponge::new(IV_CXOF128);
        // Z_0 = int64(|Z|), the length in bits
        sponge.block(custom.len() as u64 * 8);
        // Z_1 .. Z_{m-1} and the padded last block: every one is followed by the permutation
        sponge.absorb(custom);
        sponge.finish_absorbing();
        permute(&mut sponge.s, 12);
        Ok(Self { sponge })
    }

    /// Absorbs `data`.
    pub fn update(&mut self, data: &[u8]) {
        self.sponge.absorb(data);
    }

    /// Ends the absorbing and returns the output stream.
    #[must_use]
    pub fn finalize_xof(self) -> AsconXofReader {
        AsconXofReader::new(self.sponge)
    }

    /// `out.len()` octets of the output for `data` under `custom`, in one call.
    ///
    /// # Errors
    ///
    /// As [`AsconCxof128::new`].
    pub fn xof(data: &[u8], custom: &[u8], out: &mut [u8]) -> Result<(), Error> {
        let mut x = Self::new(custom)?;
        x.update(data);
        x.finalize_xof().squeeze(out);
        Ok(())
    }
}

#[cfg(feature = "fips-mode")]
const FIPS_WHY: &str = "FIPS mode: Ascon (SP 800-232) has no known-answer self-test in this module (the standard gives no example)";

/// `Ascon-AEAD128` keyed with a 128-bit key (or, with nonce masking, a 256-bit one), producing a tag of a chosen
/// length (SP 800-232 section 4).
pub struct AsconAead128 {
    key: ct::Secret<[u8; 16]>,
    /// `K_2` of the nonce-masking option (section 4.2.2).
    mask: Option<ct::Secret<[u8; 16]>>,
    tag_len: usize,
}

impl core::fmt::Debug for AsconAead128 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "AsconAead128{{ tag_len: {}, masked: {}, key: <redacted> }}",
            self.tag_len,
            self.mask.is_some()
        )
    }
}

impl AsconAead128 {
    /// An AEAD with a 16-octet `key` and a tag of `tag_len` octets (1 to 16, the leftmost octets of the 128-bit tag).
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a key that is not 16 octets or a tag length outside 1 to 16; [`Error::Fips`] in the FIPS
    /// mode (see [`AsconHash256::new`]).
    pub fn new(key: &[u8], tag_len: usize) -> Result<Self, Error> {
        #[cfg(feature = "fips-mode")]
        crate::fips::restrict(false, FIPS_WHY)?;
        Self::check_tag_len(tag_len)?;
        let key: [u8; 16] = key
            .try_into()
            .map_err(|_| Error::Invalid("Ascon-AEAD128 key must be 16 octets"))?;
        Ok(Self {
            key: ct::Secret::new(key),
            mask: None,
            tag_len,
        })
    }

    /// An AEAD with the nonce-masking option of section 4.2.2: `key` is `K_1 || K_2`, 32 octets, and the nonce is
    /// XORed with `K_2` before use. Not for use where context commitment or related-key security matters (section
    /// 4.2.2).
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a key that is not 32 octets or a bad tag length; [`Error::Fips`] in the FIPS mode.
    pub fn new_with_nonce_masking(key: &[u8], tag_len: usize) -> Result<Self, Error> {
        #[cfg(feature = "fips-mode")]
        crate::fips::restrict(false, FIPS_WHY)?;
        Self::check_tag_len(tag_len)?;
        if key.len() != 32 {
            return Err(Error::Invalid(
                "Ascon-AEAD128 with nonce masking needs a 32-octet key",
            ));
        }
        let mut k1 = [0u8; 16];
        let mut k2 = [0u8; 16];
        k1.copy_from_slice(&key[..16]);
        k2.copy_from_slice(&key[16..]);
        Ok(Self {
            key: ct::Secret::new(k1),
            mask: Some(ct::Secret::new(k2)),
            tag_len,
        })
    }

    /// [`AsconAead128::new`] after the rules of `policy`: Ascon allowed ([`crate::policy::Alg::Ascon`]) and the tag
    /// at least `aead_min_tag_len` octets.
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] for a refusal; otherwise as [`AsconAead128::new`].
    pub fn new_under_policy(
        key: &[u8],
        tag_len: usize,
        policy: &crate::policy::Policy,
    ) -> Result<Self, Error> {
        policy.check_alg(crate::policy::Alg::Ascon)?;
        policy.check_aead_tag(tag_len)?;
        Self::new(key, tag_len)
    }

    fn check_tag_len(tag_len: usize) -> Result<(), Error> {
        if (1..=TAG_LEN).contains(&tag_len) {
            Ok(())
        } else {
            Err(Error::Invalid("Ascon-AEAD128 tag must be 1 to 16 octets"))
        }
    }

    /// Algorithm 3 and Algorithm 4 in one: runs the mode over `data` in place (encrypting, or decrypting when
    /// `decrypt`) and returns the full 128-bit tag.
    fn run(
        &self,
        nonce: &[u8; 16],
        aad: &[u8],
        data: &mut [u8],
        decrypt: bool,
    ) -> ct::Secret<[u8; 16]> {
        let k = ct::Secret::new([load(&self.key[..8]), load(&self.key[8..])]);
        let mut n = ct::Secret::new(*nonce);
        if let Some(mask) = &self.mask {
            for (b, m) in n.iter_mut().zip(mask.iter()) {
                *b ^= m;
            }
        }
        // initialization: S = IV || K || N, Ascon-p[12], then K into the last 128 bits
        let mut s = ct::Secret::new([IV_AEAD128, k[0], k[1], load(&n[..8]), load(&n[8..])]);
        drop(n);
        permute(&mut s, 12);
        s[3] ^= k[0];
        s[4] ^= k[1];
        // associated data: every full block, then the padded (possibly empty) last one, each with Ascon-p[8]
        if !aad.is_empty() {
            let mut blocks = aad.chunks_exact(16);
            for b in &mut blocks {
                s[0] ^= load(&b[..8]);
                s[1] ^= load(&b[8..]);
                permute(&mut s, 8);
            }
            let rest = blocks.remainder();
            let mut last = ct::Secret::new([0u8; 16]);
            last[..rest.len()].copy_from_slice(rest);
            last[rest.len()] = 1;
            s[0] ^= load(&last[..8]);
            s[1] ^= load(&last[8..]);
            permute(&mut s, 8);
        }
        // domain separation
        s[4] ^= 0x8000_0000_0000_0000;
        // plaintext or ciphertext
        let mut blocks = data.chunks_exact_mut(16);
        for b in &mut blocks {
            let x = [load(&b[..8]), load(&b[8..])];
            let out = [s[0] ^ x[0], s[1] ^ x[1]];
            b[..8].copy_from_slice(&out[0].to_le_bytes());
            b[8..].copy_from_slice(&out[1].to_le_bytes());
            // the state takes the ciphertext: the output when encrypting, the input when decrypting
            let c = if decrypt { x } else { out };
            s[0] = c[0];
            s[1] = c[1];
            permute(&mut s, 8);
        }
        let rest = blocks.into_remainder();
        let mut rate = ct::Secret::new([0u8; 16]);
        rate[..8].copy_from_slice(&s[0].to_le_bytes());
        rate[8..].copy_from_slice(&s[1].to_le_bytes());
        for (r, d) in rate.iter_mut().zip(rest.iter_mut()) {
            let c = if decrypt { *d } else { *r ^ *d };
            *d ^= *r;
            *r = c;
        }
        // the pad bit follows the last octet, in the state
        rate[rest.len()] ^= 1;
        s[0] = load(&rate[..8]);
        s[1] = load(&rate[8..]);
        drop(rate);
        // finalization
        s[2] ^= k[0];
        s[3] ^= k[1];
        permute(&mut s, 12);
        let mut tag = ct::Secret::new([0u8; 16]);
        tag[..8].copy_from_slice(&(s[3] ^ k[0]).to_le_bytes());
        tag[8..].copy_from_slice(&(s[4] ^ k[1]).to_le_bytes());
        tag
    }

    fn nonce(nonce: &[u8]) -> Result<&[u8; 16], Error> {
        nonce
            .try_into()
            .map_err(|_| Error::Invalid("Ascon-AEAD128 nonce must be 16 octets"))
    }
}

impl Aead for AsconAead128 {
    fn key_len(&self) -> usize {
        if self.mask.is_some() { 32 } else { KEY_LEN }
    }
    fn nonce_len(&self) -> usize {
        NONCE_LEN
    }
    fn tag_len(&self) -> usize {
        self.tag_len
    }

    fn seal_detached(
        &self,
        nonce: &[u8],
        aad: &[u8],
        data: &mut [u8],
        tag: &mut [u8],
    ) -> Result<(), Error> {
        #[cfg(feature = "fips-mode")]
        crate::fips::restrict(false, FIPS_WHY)?;
        let nonce = Self::nonce(nonce)?;
        if tag.len() != self.tag_len {
            return Err(Error::Invalid(
                "Ascon-AEAD128 tag length differs from the key's",
            ));
        }
        let full = self.run(nonce, aad, data, false);
        tag.copy_from_slice(&full[..self.tag_len]);
        Ok(())
    }

    fn open_detached(
        &self,
        nonce: &[u8],
        aad: &[u8],
        data: &mut [u8],
        tag: &[u8],
    ) -> Result<(), Error> {
        #[cfg(feature = "fips-mode")]
        crate::fips::restrict(false, FIPS_WHY)?;
        let nonce = Self::nonce(nonce)?;
        if tag.len() != self.tag_len {
            return Err(Error::Invalid(
                "Ascon-AEAD128 tag length differs from the key's",
            ));
        }
        let full = self.run(nonce, aad, data, true);
        if ct::eq(&full[..self.tag_len], tag) {
            Ok(())
        } else {
            // the mode is a bijection on the data for a fixed key, nonce and associated data: encrypting the
            // plaintext again gives the ciphertext back, so a failed open leaves the buffer as it was
            drop(self.run(nonce, aad, data, false));
            Err(Error::Invalid("authentication failed"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    /// Table 6 of SP 800-232: `SBOX(x)` for `x` = 0 to 31, the five bits read `x_0 .. x_4` from the most significant.
    const TABLE_6: [u8; 32] = [
        0x4, 0xb, 0x1f, 0x14, 0x1a, 0x15, 0x9, 0x2, 0x1b, 0x5, 0x8, 0x12, 0x1d, 0x3, 0x6, 0x1c,
        0x1e, 0x13, 0x7, 0xe, 0x0, 0xd, 0x11, 0x18, 0x10, 0xc, 0x1, 0x19, 0x16, 0xa, 0xf, 0x17,
    ];

    /// The formula of equation 7, one bit slice at a time, equals the lookup table of Table 6 for all 32 inputs.
    #[test]
    fn the_sbox_formula_equals_table_6() {
        for (x, want) in TABLE_6.iter().enumerate() {
            // bit 4 of x is x_0 ... bit 0 is x_4 (the text: x = 1 is (0, 0, 0, 0, 1))
            let mut s: State = [0; 5];
            for (i, w) in s.iter_mut().enumerate() {
                *w = if (x >> (4 - i)) & 1 == 1 { u64::MAX } else { 0 };
            }
            let y = sbox(&s);
            let mut got = 0u8;
            for (i, w) in y.iter().enumerate() {
                assert!(*w == 0 || *w == u64::MAX);
                got |= u8::from(*w == u64::MAX) << (4 - i);
            }
            assert_eq!(got, *want, "SBOX({x:#x})");
        }
    }

    /// Table 12 (and Appendix A.3): the state after `Ascon-p[12](IV || 0^256)`.
    #[test]
    fn initialization_matches_table_12() {
        let want: [(u64, State); 3] = [
            (
                IV_HASH256,
                [
                    0x9b1e_5494_e934_d681,
                    0x4bc3_a01e_3337_51d2,
                    0xae65_396c_6b34_b81a,
                    0x3c7f_d4a4_d56a_4db3,
                    0x1a5c_4649_06c5_976d,
                ],
            ),
            (
                IV_XOF128,
                [
                    0xda82_ce76_8d94_47eb,
                    0xcc7c_e6c7_5f1e_f969,
                    0xe750_8fd7_8008_5631,
                    0x0ee0_ea53_416b_58cc,
                    0xe054_7524_db6f_0bde,
                ],
            ),
            (
                IV_CXOF128,
                [
                    0x6755_27c2_a0e8_de03,
                    0x43d1_2d7d_c037_7bbc,
                    0xe990_1dec_426e_81b5,
                    0x2ab1_4907_7207_80b6,
                    0x8f3f_1d02_d432_bc46,
                ],
            ),
        ];
        for (iv, state) in want {
            assert_eq!(*init_sponge(iv), state, "IV {iv:#x}");
        }
    }

    /// Table 14 is built by Appendix B equation 79: `a || 0^8 || b || c || d || e || 0^16` from Table 13, as a bit string
    /// (the first bit of a byte is its least significant, Appendix A.1), loaded little endian into the word.
    #[test]
    fn the_initial_values_follow_appendix_b() {
        // (a, b, c, d, e) per variant: AEAD128 (1, 12, 8, 128, 16), Hash256 (2, 12, 12, 256, 8), XOF128 (3, 12, 12, 0, 8),
        // CXOF128 (4, 12, 12, 0, 8)
        let iv = |a: u8, b: u8, c: u8, d: u16, e: u8| {
            let d = d.to_le_bytes();
            u64::from_le_bytes([a, 0, b | c << 4, d[0], d[1], e, 0, 0])
        };
        assert_eq!(iv(1, 12, 8, 128, 16), IV_AEAD128);
        assert_eq!(iv(2, 12, 12, 256, 8), IV_HASH256);
        assert_eq!(iv(3, 12, 12, 0, 8), IV_XOF128);
        assert_eq!(iv(4, 12, 12, 0, 8), IV_CXOF128);
    }

    // An independent transcription of the pseudocode over bit strings (`Vec<bool>`), with the conventions of
    // Appendix A: byte `i` of a string is bits `8i .. 8i+7`, the first bit of a byte is its least significant bit, a state
    // word is its 64 bits with the least significant first. It shares only `permute` with the module.

    fn bits_of(bytes: &[u8]) -> Vec<bool> {
        bytes
            .iter()
            .flat_map(|b| (0..8).map(move |i| (b >> i) & 1 == 1))
            .collect()
    }
    fn bytes_of(bits: &[bool]) -> Vec<u8> {
        bits.chunks(8)
            .map(|c| {
                c.iter()
                    .enumerate()
                    .fold(0u8, |a, (i, &b)| a | u8::from(b) << i)
            })
            .collect()
    }
    fn words_of(bits: &[bool]) -> State {
        let mut s = [0u64; 5];
        for (i, w) in s.iter_mut().enumerate() {
            for j in 0..64 {
                *w |= u64::from(bits[64 * i + j]) << j;
            }
        }
        s
    }
    fn state_bits(s: &State) -> Vec<bool> {
        let mut v = Vec::new();
        for w in s {
            for j in 0..64 {
                v.push((w >> j) & 1 == 1);
            }
        }
        v
    }
    fn iv_bits(iv: u64) -> Vec<bool> {
        (0..64).map(|j| (iv >> j) & 1 == 1).collect()
    }
    fn p(bits: &[bool], rounds: usize) -> Vec<bool> {
        let mut w = words_of(bits);
        permute(&mut w, rounds);
        state_bits(&w)
    }
    fn xor_at(s: &mut [bool], at: usize, x: &[bool]) {
        for (i, b) in x.iter().enumerate() {
            s[at + i] ^= b;
        }
    }
    fn pad(x: &[bool], r: usize) -> Vec<bool> {
        let mut v = x.to_vec();
        v.push(true);
        while v.len() % r != 0 {
            v.push(false);
        }
        v
    }

    /// Algorithm 5, 6 and 7 as written (bit strings, `parse`, `pad`).
    fn sponge_ref(iv: u64, custom: Option<&[u8]>, msg: &[u8], out_bytes: usize) -> Vec<u8> {
        let mut s = iv_bits(iv);
        s.extend(core::iter::repeat_n(false, 256));
        s = p(&s, 12);
        if let Some(z) = custom {
            // Z_0 = int64(|Z|): the integer, so its bits least significant first
            let z0 = (z.len() as u64) * 8;
            xor_at(&mut s, 0, &iv_bits(z0));
            s = p(&s, 12);
            let zp = pad(&bits_of(z), 64);
            for blk in zp.chunks(64) {
                xor_at(&mut s, 0, blk);
                s = p(&s, 12);
            }
        }
        let mp = pad(&bits_of(msg), 64);
        let n = mp.len() / 64;
        for (i, blk) in mp.chunks(64).enumerate() {
            xor_at(&mut s, 0, blk);
            if i + 1 < n {
                s = p(&s, 12);
            }
        }
        s = p(&s, 12);
        let h = out_bytes.div_ceil(8);
        let mut out = Vec::new();
        for i in 0..h {
            out.extend_from_slice(&s[..64]);
            if i + 1 < h {
                s = p(&s, 12);
            }
        }
        let mut bytes = bytes_of(&out);
        bytes.truncate(out_bytes);
        bytes
    }

    /// Algorithm 3 (encryption) as written.
    fn aead_ref(key: &[u8; 16], nonce: &[u8; 16], aad: &[u8], pt: &[u8]) -> (Vec<u8>, [u8; 16]) {
        let kb = bits_of(key);
        let mut s = iv_bits(IV_AEAD128);
        s.extend(&kb);
        s.extend(bits_of(nonce));
        s = p(&s, 12);
        xor_at(&mut s, 192, &kb);
        if !aad.is_empty() {
            for blk in pad(&bits_of(aad), 128).chunks(128) {
                xor_at(&mut s, 0, blk);
                s = p(&s, 8);
            }
        }
        s[319] ^= true;
        let bits = bits_of(pt);
        let full = bits.len() / 128;
        let mut c = Vec::new();
        for i in 0..full {
            xor_at(&mut s, 0, &bits[128 * i..128 * (i + 1)]);
            c.extend_from_slice(&s[..128]);
            s = p(&s, 8);
        }
        let last = &bits[128 * full..];
        let l = last.len();
        xor_at(&mut s, 0, &pad(last, 128));
        c.extend_from_slice(&s[..l]);
        let mut fin = alloc::vec![false; 128];
        fin.extend(&kb);
        fin.extend(core::iter::repeat_n(false, 64));
        xor_at(&mut s, 0, &fin);
        s = p(&s, 12);
        let mut t = s[192..320].to_vec();
        xor_at(&mut t, 0, &kb);
        let mut tag = [0u8; 16];
        tag.copy_from_slice(&bytes_of(&t));
        (bytes_of(&c), tag)
    }

    fn sample(len: usize, seed: u8) -> Vec<u8> {
        (0..len)
            .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
            .collect()
    }

    #[test]
    fn hash_and_xofs_equal_the_bit_string_transcription() {
        for len in (0..40).chain([63, 64, 65, 127, 128, 129, 200]) {
            let m = sample(len, 3);
            assert_eq!(
                AsconHash256::digest(&m).to_vec(),
                sponge_ref(IV_HASH256, None, &m, 32),
                "hash {len}"
            );
            for out in [1usize, 7, 8, 9, 32, 100] {
                let mut got = alloc::vec![0u8; out];
                AsconXof128::xof(&m, &mut got);
                assert_eq!(got, sponge_ref(IV_XOF128, None, &m, out), "xof {len} {out}");
            }
            for clen in [0usize, 1, 7, 8, 9, 100, 256] {
                let z = sample(clen, 77);
                let mut got = alloc::vec![0u8; 40];
                AsconCxof128::xof(&m, &z, &mut got).unwrap();
                assert_eq!(
                    got,
                    sponge_ref(IV_CXOF128, Some(&z), &m, 40),
                    "cxof {len} {clen}"
                );
            }
        }
        assert!(AsconCxof128::new(&[0u8; 257]).is_err());
    }

    /// Hash256 is the XOF's construction with another IV, 32 octets: the two differ only by the IV.
    #[test]
    fn streaming_in_pieces_equals_one_call() {
        let m = sample(300, 9);
        let want = AsconHash256::digest(&m);
        for step in [1usize, 3, 8, 13, 64] {
            let mut h = AsconHash256::new();
            for c in m.chunks(step) {
                h.update(c);
            }
            assert_eq!(h.finalize(), want);
        }
        let mut whole = [0u8; 50];
        AsconXof128::xof(&m, &mut whole);
        let mut x = AsconXof128::new();
        x.update(&m[..100]);
        x.update(&m[100..]);
        let mut r = x.finalize_xof();
        let mut got = [0u8; 50];
        for chunk in got.chunks_mut(7) {
            r.squeeze(chunk);
        }
        assert_eq!(got, whole);
    }

    #[test]
    fn aead_equals_the_bit_string_transcription_and_round_trips() {
        let key: [u8; 16] = core::array::from_fn(|i| i as u8);
        let nonce: [u8; 16] = core::array::from_fn(|i| 0x40 + i as u8);
        let a = AsconAead128::new(&key, 16).unwrap();
        for alen in [0usize, 1, 15, 16, 17, 40] {
            for plen in [0usize, 1, 15, 16, 17, 31, 32, 33, 50] {
                let aad = sample(alen, 5);
                let pt = sample(plen, 11);
                let (c_ref, t_ref) = aead_ref(&key, &nonce, &aad, &pt);
                let mut data = pt.clone();
                let mut tag = [0u8; 16];
                a.seal_detached(&nonce, &aad, &mut data, &mut tag).unwrap();
                assert_eq!((&data, &tag), (&c_ref, &t_ref), "aad {alen} pt {plen}");
                a.open_detached(&nonce, &aad, &mut data, &tag).unwrap();
                assert_eq!(data, pt);
                // a bad tag leaves the ciphertext as it was
                data.clone_from(&c_ref);
                let mut bad = tag;
                bad[3] ^= 0x10;
                assert!(a.open_detached(&nonce, &aad, &mut data, &bad).is_err());
                assert_eq!(
                    data, c_ref,
                    "failed open must restore the ciphertext (aad {alen} pt {plen})"
                );
            }
        }
    }

    #[test]
    fn a_failed_open_restores_the_buffer_for_every_corruption() {
        let a = AsconAead128::new(&[7u8; 16], 16).unwrap();
        let mut buf = sample(70, 1);
        let mut tag = [0u8; 16];
        a.seal_detached(&[1u8; 16], b"ad", &mut buf, &mut tag)
            .unwrap();
        let sealed = buf.clone();
        for i in 0..buf.len() {
            let mut c = sealed.clone();
            c[i] ^= 0x80;
            let copy = c.clone();
            assert!(a.open_detached(&[1u8; 16], b"ad", &mut c, &tag).is_err());
            assert_eq!(c, copy);
        }
    }

    #[test]
    fn wipes_the_state_and_buffers() {
        let before = ct::observe::nonzero_drops();
        let _ = AsconHash256::digest(b"secret input of some length");
        // the state, and the padded last block; the input buffer is cleared before its guard drops (a zero guard)
        assert_eq!(ct::observe::nonzero_drops() - before, 2);
    }
}
