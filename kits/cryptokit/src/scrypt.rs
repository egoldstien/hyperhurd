//! scrypt (RFC 7914): `scrypt (P, S, N, r, p, dkLen)` over the Salsa20/8 core, scryptBlockMix, scryptROMix and
//! PBKDF2-HMAC-SHA-256.
//!
//! Read from RFC 7914: the parameters (section 2), Salsa20/8 Core (section 3, the C reference), scryptBlockMix (4),
//! scryptROMix (5) and scrypt (6). The checks are the vectors of sections 8 to 12: the core, BlockMix and ROMix on the
//! first scrypt vector, and the four scrypt vectors (the last, `N = 2^20`, needs 1 GiB and is an ignored test).
//!
//! **Parameter rules.** `N` is a power of two, larger than 1 and below `2^(16 r)`; `r` is at least 1; `p` is at least 1
//! and at most `(2^32 - 1) / (4 r)`; `dkLen` is 1 to `(2^32 - 1) * 32` octets. These are the RFC's rules and are
//! refused with [`Error::Invalid`] or [`Error::TooLong`]. **Nothing else is limited here:** the memory the work needs,
//! `128 * r * N` octets for the table plus a little more, is a deployment's choice. [`Params::memory_bytes`] says what a
//! parameter set costs and [`scrypt_bounded`] refuses one that costs more than the caller allows, so a value that comes
//! from an untrusted file (a PKCS #8 header) cannot make this crate allocate what the caller did not agree to;
//! [`scrypt_under_policy`] applies a [`crate::policy::Policy`] (memory floor and ceiling, salt, output length).
//!
//! **Side channels.** scryptROMix reads the table at an index taken from the data (`Integerify (X) mod N`): that
//! memory access is what the function is made of, so a cache-timing observer on the same machine learns bits of the
//! intermediate state. scrypt is for passwords hashed on a machine the attacker does not share; the module makes no
//! claim beyond that. There is no other branch or index on the data. The table, the two working blocks and the
//! derived `B` are held in guards that are wiped on every exit, and so is the Salsa20/8 state.
//!
//! In the FIPS mode scrypt is refused: it is not an approved function and has no self-test here.
//!
//! <!-- example: scrypt rfc7914 12 v1 -->
//! # Example
//!
//! The first vector of RFC 7914 section 12: an empty password and salt, `N = 16`, `r = 1`, `p = 1`, 64 octets. Choose
//! parameters for a real password from the cost you can afford; [`Params::memory_bytes`] says what a set costs and
//! [`scrypt_bounded`] refuses one that costs more than the caller allows.
//!
//! ```
//! use cryptokit::scrypt::{Params, scrypt};
//! # fn hex(s: &str) -> Vec<u8> {
//! #     let digits: Vec<u8> = s.bytes().filter(u8::is_ascii_hexdigit).collect();
//! #     digits
//! #         .chunks(2)
//! #         .map(|p| u8::from_str_radix(core::str::from_utf8(p).unwrap(), 16).unwrap())
//! #         .collect()
//! # }
//!
//! let mut out = [0u8; 64];
//! scrypt(b"", b"", &Params::new(16, 1, 1).unwrap(), &mut out).unwrap();
//! assert_eq!(
//!     out.to_vec(),
//!     hex("77d6576238657b203b19ca42c18a0497 f16b4844e3074ae8dfdffa3fede21442
//!          fcd0069ded0948f8326a753a0fc81f17 e8d3e0fb2e0d3628cf35e20c38d18906")
//! );
//! ```

#![allow(
    clippy::doc_markdown,
    reason = "algorithm and standard names (BLAKE2b, KMAC128, prf+, PBKDF2) are prose, not code"
)]
#![allow(
    clippy::many_single_char_names,
    reason = "the names of RFC 7914 (N, r, p, B, V, X, T)"
)]
#![allow(
    clippy::cast_possible_truncation,
    reason = "N and the table are checked to fit a usize by Params::memory_bytes before any cast"
)]

use crate::ct;
use crate::error::Error;
use crate::pbkdf2::pbkdf2;
use crate::sha2::Sha256;
use alloc::vec;

/// The cost parameters of scrypt: `N`, `r` and `p`. Not secret.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Params {
    n: u64,
    r: u32,
    p: u32,
}

impl Params {
    /// Checks the rules of RFC 7914 section 2 on `n` (the cost `N`, not its logarithm), `r` and `p`.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when `N` is not a power of two larger than 1 or is not below `2^(16 r)`, when `r` is 0, or
    /// when `p` is 0; [`Error::TooLong`] when `p` exceeds `(2^32 - 1) / (4 r)`.
    pub fn new(n: u64, r: u32, p: u32) -> Result<Self, Error> {
        if r == 0 {
            return Err(Error::Invalid("scrypt block size r is at least 1"));
        }
        if n < 2 || !n.is_power_of_two() {
            return Err(Error::Invalid("scrypt N is a power of two above 1"));
        }
        // N < 2^(128 r / 8) = 2^(16 r)
        if u64::from(r) < 4 && n.trailing_zeros() >= 16 * r {
            return Err(Error::Invalid("scrypt N is below 2^(16 r)"));
        }
        if p == 0 {
            return Err(Error::Invalid("scrypt parallelization p is at least 1"));
        }
        // p <= ((2^32 - 1) * 32) / (128 r)
        if u64::from(p) > (u64::from(u32::MAX) * 32) / (128 * u64::from(r)) {
            return Err(Error::TooLong("scrypt p exceeds (2^32 - 1) * 32 / (128 r)"));
        }
        Ok(Self { n, r, p })
    }

    /// `N`.
    #[must_use]
    pub const fn n(&self) -> u64 {
        self.n
    }

    /// `r`.
    #[must_use]
    pub const fn r(&self) -> u32 {
        self.r
    }

    /// `p`.
    #[must_use]
    pub const fn p(&self) -> u32 {
        self.p
    }

    /// The octets of working memory the derivation allocates: the table `V` (`128 r N`), two working blocks (`2 * 128
    /// r`) and `B` (`128 r p`). `None` when that does not fit a `usize`.
    #[must_use]
    pub fn memory_bytes(&self) -> Option<usize> {
        let block = 128usize.checked_mul(usize::try_from(self.r).ok()?)?;
        let table = block.checked_mul(usize::try_from(self.n).ok()?)?;
        let b = block.checked_mul(usize::try_from(self.p).ok()?)?;
        table.checked_add(block.checked_mul(2)?)?.checked_add(b)
    }
}

/// The Salsa20/8 core of RFC 7914 section 3 on 16 little-endian words, in place.
fn salsa20_8(b: &mut [u32; 16]) {
    let mut x = *b;
    for _ in 0..4 {
        x[4] ^= x[0].wrapping_add(x[12]).rotate_left(7);
        x[8] ^= x[4].wrapping_add(x[0]).rotate_left(9);
        x[12] ^= x[8].wrapping_add(x[4]).rotate_left(13);
        x[0] ^= x[12].wrapping_add(x[8]).rotate_left(18);
        x[9] ^= x[5].wrapping_add(x[1]).rotate_left(7);
        x[13] ^= x[9].wrapping_add(x[5]).rotate_left(9);
        x[1] ^= x[13].wrapping_add(x[9]).rotate_left(13);
        x[5] ^= x[1].wrapping_add(x[13]).rotate_left(18);
        x[14] ^= x[10].wrapping_add(x[6]).rotate_left(7);
        x[2] ^= x[14].wrapping_add(x[10]).rotate_left(9);
        x[6] ^= x[2].wrapping_add(x[14]).rotate_left(13);
        x[10] ^= x[6].wrapping_add(x[2]).rotate_left(18);
        x[3] ^= x[15].wrapping_add(x[11]).rotate_left(7);
        x[7] ^= x[3].wrapping_add(x[15]).rotate_left(9);
        x[11] ^= x[7].wrapping_add(x[3]).rotate_left(13);
        x[15] ^= x[11].wrapping_add(x[7]).rotate_left(18);
        x[1] ^= x[0].wrapping_add(x[3]).rotate_left(7);
        x[2] ^= x[1].wrapping_add(x[0]).rotate_left(9);
        x[3] ^= x[2].wrapping_add(x[1]).rotate_left(13);
        x[0] ^= x[3].wrapping_add(x[2]).rotate_left(18);
        x[6] ^= x[5].wrapping_add(x[4]).rotate_left(7);
        x[7] ^= x[6].wrapping_add(x[5]).rotate_left(9);
        x[4] ^= x[7].wrapping_add(x[6]).rotate_left(13);
        x[5] ^= x[4].wrapping_add(x[7]).rotate_left(18);
        x[11] ^= x[10].wrapping_add(x[9]).rotate_left(7);
        x[8] ^= x[11].wrapping_add(x[10]).rotate_left(9);
        x[9] ^= x[8].wrapping_add(x[11]).rotate_left(13);
        x[10] ^= x[9].wrapping_add(x[8]).rotate_left(18);
        x[12] ^= x[15].wrapping_add(x[14]).rotate_left(7);
        x[13] ^= x[12].wrapping_add(x[15]).rotate_left(9);
        x[14] ^= x[13].wrapping_add(x[12]).rotate_left(13);
        x[15] ^= x[14].wrapping_add(x[13]).rotate_left(18);
    }
    for (o, xi) in b.iter_mut().zip(&x) {
        *o = o.wrapping_add(*xi);
    }
    ct::zeroize_u32(&mut x);
}

/// scryptBlockMix (RFC 7914 section 4) of `input` (`2 r` blocks of 16 words) into `output`.
fn block_mix(input: &[u32], output: &mut [u32], r: usize) {
    let mut x = [0u32; 16];
    x.copy_from_slice(&input[(2 * r - 1) * 16..2 * r * 16]);
    for i in 0..2 * r {
        for (xw, iw) in x.iter_mut().zip(&input[i * 16..i * 16 + 16]) {
            *xw ^= iw;
        }
        salsa20_8(&mut x);
        // even outputs first, then odd ones
        let dest = if i % 2 == 0 { i / 2 } else { r + i / 2 };
        output[dest * 16..dest * 16 + 16].copy_from_slice(&x);
    }
    ct::zeroize_u32(&mut x);
}

/// scryptROMix (RFC 7914 section 5) of `x` (`32 r` words) in place. `t` is a scratch block of the same size and `v` the
/// table of `n` blocks.
fn ro_mix(x: &mut [u32], t: &mut [u32], v: &mut [u32], n: u64, r: usize) {
    let words = 32 * r;
    // N is bounded by the table that was allocated, so it fits a usize
    let n_us = n as usize;
    for i in 0..n_us {
        v[i * words..(i + 1) * words].copy_from_slice(x);
        block_mix(x, t, r);
        x.copy_from_slice(t);
    }
    for _ in 0..n_us {
        // Integerify: the last block as a little-endian integer, reduced mod the power of two N
        let last = (2 * r - 1) * 16;
        let low = u64::from(x[last]) | (u64::from(x[last + 1]) << 32);
        let j = (low & (n - 1)) as usize;
        for (xw, vw) in x.iter_mut().zip(&v[j * words..(j + 1) * words]) {
            *xw ^= vw;
        }
        block_mix(x, t, r);
        x.copy_from_slice(t);
    }
}

/// scrypt: fills `out` with `DK` for `password`, `salt` and `params`.
///
/// Allocates [`Params::memory_bytes`] octets; use [`scrypt_bounded`] when the parameters are not the caller's own.
///
/// # Errors
///
/// [`Error::Invalid`] for an empty `out`, [`Error::TooLong`] when `out` is longer than `(2^32 - 1) * 32` octets or the
/// working memory does not fit the address space, [`Error::Fips`] in the FIPS mode.
pub fn scrypt(password: &[u8], salt: &[u8], params: &Params, out: &mut [u8]) -> Result<(), Error> {
    scrypt_bounded(password, salt, params, usize::MAX, out)
}

/// [`scrypt`] that first checks [`Params::memory_bytes`] against `max_memory` octets and refuses before it allocates.
///
/// # Errors
///
/// As [`scrypt`]; [`Error::TooLong`] when the working memory exceeds `max_memory`.
pub fn scrypt_bounded(
    password: &[u8],
    salt: &[u8],
    params: &Params,
    max_memory: usize,
    out: &mut [u8],
) -> Result<(), Error> {
    #[cfg(feature = "fips-mode")]
    crate::fips::restrict(false, "FIPS mode: scrypt has no self-test in this crate")?;
    if out.is_empty() {
        return Err(Error::Invalid("scrypt derives at least one octet"));
    }
    if (out.len() as u64) > u64::from(u32::MAX) * 32 {
        return Err(Error::TooLong("scrypt derived key too long"));
    }
    let mem = params
        .memory_bytes()
        .ok_or(Error::TooLong("scrypt working memory does not fit"))?;
    if mem > max_memory {
        return Err(Error::TooLong(
            "scrypt working memory over the allowed bound",
        ));
    }
    let r = params.r as usize;
    let block_bytes = 128 * r;
    let words = 32 * r;
    let p = params.p as usize;

    // B = PBKDF2-HMAC-SHA256 (P, S, 1, p * 128 * r)
    let mut b = ct::Secret::new(vec![0u8; block_bytes * p]);
    pbkdf2::<Sha256>(password, salt, 1, &mut b)?;

    // work = x | t | v, one guard
    let table = words * (params.n as usize);
    let mut work = ct::Secret::new(vec![0u32; 2 * words + table]);
    for chunk in b.chunks_mut(block_bytes) {
        let (x, rest) = work.split_at_mut(words);
        let (t, v) = rest.split_at_mut(words);
        for (w, le) in x.iter_mut().zip(chunk.chunks_exact(4)) {
            *w = u32::from_le_bytes([le[0], le[1], le[2], le[3]]);
        }
        ro_mix(x, t, v, params.n, r);
        for (w, le) in x.iter().zip(chunk.chunks_exact_mut(4)) {
            le.copy_from_slice(&w.to_le_bytes());
        }
    }
    drop(work);

    // DK = PBKDF2-HMAC-SHA256 (P, B, 1, dkLen)
    pbkdf2::<Sha256>(password, &b, 1, out)
}

/// [`scrypt_bounded`] after the rules of `policy`: [`crate::policy::Alg::Scrypt`] allowed, the salt and the output
/// at least the policy's minima, and the working memory between `kdf_min_memory_bytes` and `kdf_max_memory_bytes`. The
/// iteration count of the policy is compared with `N * p`.
///
/// # Errors
///
/// [`Error::Policy`] for a refusal; otherwise as [`scrypt_bounded`].
pub fn scrypt_under_policy(
    password: &[u8],
    salt: &[u8],
    params: &Params,
    out: &mut [u8],
    policy: &crate::policy::Policy,
) -> Result<(), Error> {
    let mem = params
        .memory_bytes()
        .ok_or(Error::TooLong("scrypt working memory does not fit"))?;
    policy.check_memory_kdf(
        crate::policy::Alg::Scrypt,
        salt.len(),
        params.n.saturating_mul(u64::from(params.p)),
        out.len(),
        mem,
    )?;
    scrypt_bounded(password, salt, params, policy.kdf_max_memory_bytes, out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    fn hex(s: &str) -> Vec<u8> {
        let s: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
        s.chunks(2)
            .map(|p| u8::from_str_radix(core::str::from_utf8(p).unwrap(), 16).unwrap())
            .collect()
    }

    fn words(bytes: &[u8]) -> Vec<u32> {
        bytes
            .chunks_exact(4)
            .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
            .collect()
    }

    fn bytes(words: &[u32]) -> Vec<u8> {
        words.iter().flat_map(|w| w.to_le_bytes()).collect()
    }

    const BLOCK_IN: &str = "f7 ce 0b 65 3d 2d 72 a4 10 8c f5 ab e9 12 ff dd
        77 76 16 db bb 27 a7 0e 82 04 f3 ae 2d 0f 6f ad
        89 f6 8f 48 11 d1 e8 7b cc 3b d7 40 0a 9f fd 29
        09 4f 01 84 63 95 74 f3 9a e5 a1 31 52 17 bc d7
        89 49 91 44 72 13 bb 22 6c 25 b5 4d a8 63 70 fb
        cd 98 43 80 37 46 66 bb 8f fc b5 bf 40 c2 54 b0
        67 d2 7c 51 ce 4a d5 fe d8 29 c9 0b 50 5a 57 1b
        7f 4d 1c ad 6a 52 3c da 77 0e 67 bc ea af 7e 89";

    /// RFC 7914 section 8, the first Salsa20/8 core pair of the first scrypt vector.
    #[test]
    fn salsa20_8_rfc7914_section_8() {
        let input = hex("7e 87 9a 21 4f 3e c9 86 7c a9 40 e6 41 71 8f 26
            ba ee 55 5b 8c 61 c1 b5 0d f8 46 11 6d cd 3b 1d
            ee 24 f3 19 df 9b 3d 85 14 12 1e 4b 5a c5 aa 32
            76 02 1d 29 09 c7 48 29 ed eb c6 8d b8 b8 c2 5e");
        let want = hex("a4 1f 85 9c 66 08 cc 99 3b 81 ca cb 02 0c ef 05
            04 4b 21 81 a2 fd 33 7d fd 7b 1c 63 96 68 2f 29
            b4 39 31 68 e3 c9 e6 bc fe 6b c5 b7 a0 6d 96 ba
            e4 24 cc 10 2c 91 74 5c 24 ad 67 3d c7 61 8f 81");
        let mut s: [u32; 16] = words(&input).try_into().unwrap();
        salsa20_8(&mut s);
        assert_eq!(bytes(&s), want);
    }

    /// RFC 7914 section 9, scryptBlockMix with r = 1.
    #[test]
    fn block_mix_rfc7914_section_9() {
        let want = hex("a4 1f 85 9c 66 08 cc 99 3b 81 ca cb 02 0c ef 05
            04 4b 21 81 a2 fd 33 7d fd 7b 1c 63 96 68 2f 29
            b4 39 31 68 e3 c9 e6 bc fe 6b c5 b7 a0 6d 96 ba
            e4 24 cc 10 2c 91 74 5c 24 ad 67 3d c7 61 8f 81
            20 ed c9 75 32 38 81 a8 05 40 f6 4c 16 2d cd 3c
            21 07 7c fe 5f 8d 5f e2 b1 a4 16 8f 95 36 78 b7
            7d 3b 3d 80 3b 60 e4 ab 92 09 96 e5 9b 4d 53 b6
            5d 2a 22 58 77 d5 ed f5 84 2c b9 f1 4e ef e4 25");
        let input = words(&hex(BLOCK_IN));
        let mut out = vec![0u32; 32];
        block_mix(&input, &mut out, 1);
        assert_eq!(bytes(&out), want);
    }

    /// RFC 7914 section 10, scryptROMix with r = 1 and N = 16.
    #[test]
    fn ro_mix_rfc7914_section_10() {
        let want = hex("79 cc c1 93 62 9d eb ca 04 7f 0b 70 60 4b f6 b6
            2c e3 dd 4a 96 26 e3 55 fa fc 61 98 e6 ea 2b 46
            d5 84 13 67 3b 99 b0 29 d6 65 c3 57 60 1f b4 26
            a0 b2 f4 bb a2 00 ee 9f 0a 43 d1 9b 57 1a 9c 71
            ef 11 42 e6 5d 5a 26 6f dd ca 83 2c e5 9f aa 7c
            ac 0b 9c f1 be 2b ff ca 30 0d 01 ee 38 76 19 c4
            ae 12 fd 44 38 f2 03 a0 e4 e1 c4 7e c3 14 86 1f
            4e 90 87 cb 33 39 6a 68 73 e8 f9 d2 53 9a 4b 8e");
        let mut x = words(&hex(BLOCK_IN));
        let mut t = vec![0u32; 32];
        let mut v = vec![0u32; 32 * 16];
        ro_mix(&mut x, &mut t, &mut v, 16, 1);
        assert_eq!(bytes(&x), want);
    }

    /// The table, the two blocks and `B` are in guards that hold secret data when they drop: the first PBKDF2 call
    /// makes `p * 128 * r / 32` accumulator guards, the second `ceil (dkLen / 32)`, and scrypt adds `B` and the
    /// working vector. (Removing either guard fails this.)
    #[test]
    fn working_memory_is_wiped() {
        let params = Params::new(16, 1, 1).unwrap();
        let before = ct::observe::nonzero_drops();
        let mut out = [0u8; 64];
        scrypt(b"", b"", &params, &mut out).unwrap();
        assert_eq!(ct::observe::nonzero_drops() - before, 4 + 2 + 2);
    }

    /// A refused call allocates and wipes nothing.
    #[test]
    fn a_refused_call_holds_no_secret() {
        let params = Params::new(1 << 10, 8, 1).unwrap();
        let before = ct::observe::drops();
        let mut out = [0u8; 16];
        assert!(scrypt_bounded(b"p", b"s", &params, 1 << 20, &mut out).is_err());
        assert_eq!(ct::observe::drops() - before, 0);
    }
}
