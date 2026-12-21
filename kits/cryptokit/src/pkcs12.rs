//! The PKCS #12 key, IV and MAC-key derivation of RFC 7292 appendix B, over any [`Hash`] of the crate, and the PKCS #12
//! password encoding of appendix B.1 ([`BmpPassword`]).
//!
//! Read from RFC 7292 appendix B: the password as a BMPString with a NUL terminator (B.1), the general method (B.2: the
//! diversifier `D` of `v` copies of the ID byte, `S` and `P` the salt and password repeated to a multiple of `v`,
//! `I = S || P`, `A_i = H^r (D || I)`, `B` the copies of `A_i` cut at `v`, `I_j = (I_j + B + 1) mod 2^v`, the
//! first `n` bits of `A_1 || A_2 || ...`) and the three ID bytes (B.3: 1 key, 2 IV, 3 MAC key), and the key length of the
//! integrity mode (B.4: the hash output length). Erratum 4356 (the "A2" of step 6A is "A_i", the hash is applied to `D ||
//! I`, not to `D || 1`) is applied.
//!
//! **Legacy and deprecated.** RFC 7292 says this method "is not recommended and is deprecated for new usage" except for
//! the integrity mode, which still uses it. It is in `full` and `default` because it is only a derivation over a hash
//! (the hash is the caller's choice: SHA-1, MD5 and MD2 appear in old files, SHA-224 to SHA-512 in new ones); a
//! [`crate::policy::Policy`] switches it off with [`crate::policy::Alg::Pkcs12Kdf`] and the FIPS mode refuses it.
//!
//! **The block size `v`.** RFC 7292 table (B.2) says `v` is 512 bits for MD2, MD5, SHA-1, SHA-224 and SHA-256, and 1024
//! for SHA-384, SHA-512, SHA-512/224 and SHA-512/256. [`derive()`](fn@derive) takes `v` from [`Hash::BLOCK_LEN`], which is right for all
//! of these except MD2 (whose block is 16 octets): for MD2 call [`derive_with_block_len`] with 64. For the SHA-3 family
//! (not in the RFC) `v` is the rate, which is what a user of this module would get from OpenSSL-style code, and is
//! unverified.
//!
//! **Cost and secrets.** The work is `ceil (n / u)` times `r` hash calls over `D || I`, `I` being `v` times the number of
//! blocks of the password and the salt: time depends on the lengths and the iteration count only. `I`, the diversifier
//! block and every `A_i` are in guards wiped on every exit.

#![allow(
    clippy::doc_markdown,
    reason = "algorithm and standard names (BLAKE2b, KMAC128, prf+, PBKDF2) are prose, not code"
)]
#![allow(
    clippy::many_single_char_names,
    reason = "the names of RFC 7292 appendix B (D, S, P, I, A, B, u, v, r, c)"
)]

use crate::ct;
use crate::error::Error;
use crate::hash::{Digest, Hash, MAX_BLOCK_LEN, MAX_OUTPUT_LEN};
use crate::hmac::Hmac;
use alloc::vec;
use alloc::vec::Vec;

/// The ID byte for key material (RFC 7292 B.3).
pub const ID_KEY: u8 = 1;
/// The ID byte for an initial value.
pub const ID_IV: u8 = 2;
/// The ID byte for an integrity (MAC) key.
pub const ID_MAC: u8 = 3;

/// A password in the PKCS #12 encoding: UTF-16 big-endian with no byte order mark and a NUL (two zero octets) at the
/// end (RFC 7292 B.1, "Beavis" is the 14 octets `00 42 00 65 00 61 00 76 00 69 00 73 00 00`). It is wiped when
/// dropped and its `Debug` shows no octet.
///
/// A character outside the Basic Multilingual Plane becomes a surrogate pair, as in common implementations; RFC 7292
/// says BMPString, which has no such character, so that case is outside the specification.
pub struct BmpPassword {
    bytes: ct::Secret<Vec<u8>>,
}

impl BmpPassword {
    /// Encodes `password` as the RFC 7292 B.1 byte string, including the terminating `00 00`.
    #[must_use]
    pub fn new(password: &str) -> Self {
        let mut bytes = Vec::with_capacity(2 * password.len() + 2);
        for unit in password.encode_utf16() {
            bytes.extend_from_slice(&unit.to_be_bytes());
        }
        bytes.extend_from_slice(&[0, 0]);
        Self {
            bytes: ct::Secret::new(bytes),
        }
    }

    /// The empty password **without** a terminator: zero octets. Some implementations treat the empty password this way
    /// and others as `00 00` (that is [`BmpPassword::new`] of `""`); a file made by one is not read by the other.
    #[must_use]
    pub fn empty_without_terminator() -> Self {
        Self {
            bytes: ct::Secret::new(Vec::new()),
        }
    }

    /// The encoded octets.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

impl core::fmt::Debug for BmpPassword {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("BmpPassword { .. }")
    }
}

/// `dst = (dst + b + 1) mod 2^(8 dst.len ())` over big-endian octets, `b` as long as `dst`.
fn add_block_plus_one(dst: &mut [u8], b: &[u8]) {
    let mut carry = 1u16;
    for (d, x) in dst.iter_mut().rev().zip(b.iter().rev()) {
        let sum = u16::from(*d) + u16::from(*x) + carry;
        *d = sum.to_le_bytes()[0];
        carry = sum >> 8;
    }
}

/// `s` repeated to `v * ceil (len / v)` octets, the last copy truncated (steps 2 and 3).
fn stretch(out: &mut Vec<u8>, s: &[u8], v: usize) {
    if s.is_empty() {
        return;
    }
    let target = v * s.len().div_ceil(v);
    for i in 0..target {
        out.push(s[i % s.len()]);
    }
}

/// The derivation of RFC 7292 appendix B.2 for the purpose `id`, with a block size of `v` octets for the hash `H`.
///
/// # Errors
///
/// [`Error::Invalid`] for 0 iterations, an empty `out` or a `v` of 0 or over [`MAX_BLOCK_LEN`]; [`Error::Fips`] in the
/// FIPS mode.
pub fn derive_with_block_len<H: Hash>(
    v: usize,
    id: u8,
    password: &[u8],
    salt: &[u8],
    iterations: u64,
    out: &mut [u8],
) -> Result<(), Error> {
    #[cfg(feature = "fips-mode")]
    crate::fips::restrict(
        false,
        "FIPS mode: the PKCS #12 derivation is not an approved function",
    )?;
    if iterations == 0 {
        return Err(Error::Invalid(
            "PKCS #12 derivation needs at least one iteration",
        ));
    }
    if v == 0 || v > MAX_BLOCK_LEN {
        return Err(Error::Invalid("PKCS #12 block size out of range"));
    }
    if out.is_empty() {
        return Err(Error::Invalid(
            "PKCS #12 derivation derives at least one octet",
        ));
    }
    let u = H::OUTPUT_LEN;
    // I = S || P, a multiple of v octets
    let mut i_buf = ct::Secret::new(Vec::with_capacity(
        v * (salt.len().div_ceil(v) + password.len().div_ceil(v)),
    ));
    stretch(&mut i_buf, salt, v);
    stretch(&mut i_buf, password, v);
    let d = ct::Secret::new(vec![id; v]);
    let mut b = ct::Secret::new(vec![0u8; v]);
    let mut a = ct::Secret::new([0u8; MAX_OUTPUT_LEN]);
    let c = out.len().div_ceil(u);
    for (n, chunk) in out.chunks_mut(u).enumerate() {
        // A_i = H^r (D || I)
        let mut h = H::new();
        h.update(&d);
        h.update(&i_buf);
        let mut t = h.finalize_reset();
        for _ in 1..iterations {
            h.update(t.as_bytes());
            t = h.finalize_reset();
        }
        a[..u].copy_from_slice(t.as_bytes());
        chunk.copy_from_slice(&a[..chunk.len()]);
        if n + 1 < c {
            // B = copies of A_i cut at v octets; I_j = (I_j + B + 1) mod 2^v
            for (k, x) in b.iter_mut().enumerate() {
                *x = a[k % u];
            }
            for block in i_buf.chunks_mut(v) {
                add_block_plus_one(block, &b);
            }
        }
    }
    Ok(())
}

/// The derivation of RFC 7292 appendix B.2 with `v` taken from [`Hash::BLOCK_LEN`] (see the module documentation for MD2).
///
/// # Errors
///
/// As [`derive_with_block_len`].
pub fn derive<H: Hash>(
    id: u8,
    password: &[u8],
    salt: &[u8],
    iterations: u64,
    out: &mut [u8],
) -> Result<(), Error> {
    derive_with_block_len::<H>(H::BLOCK_LEN, id, password, salt, iterations, out)
}

/// The integrity key of password integrity mode (B.4): `ID = 3` and `u` octets, `u` the hash output length. It is
/// returned in a [`Digest`], which wipes itself.
///
/// # Errors
///
/// As [`derive()`](fn@derive).
pub fn mac_key<H: Hash>(password: &[u8], salt: &[u8], iterations: u64) -> Result<Digest, Error> {
    let mut key = ct::Secret::new([0u8; MAX_OUTPUT_LEN]);
    derive::<H>(
        ID_MAC,
        password,
        salt,
        iterations,
        &mut key[..H::OUTPUT_LEN],
    )?;
    Ok(Digest::from_bytes(&key[..H::OUTPUT_LEN]))
}

/// The MAC of password integrity mode: HMAC over `H` keyed with [`mac_key`] of `H`, over `data` (the content of the
/// `authSafe`).
///
/// # Errors
///
/// As [`derive()`](fn@derive).
pub fn mac<H: Hash>(
    password: &[u8],
    salt: &[u8],
    iterations: u64,
    data: &[u8],
) -> Result<Digest, Error> {
    let key = mac_key::<H>(password, salt, iterations)?;
    let mut m = Hmac::<H>::new_unchecked(key.as_bytes());
    m.update(data);
    Ok(m.finalize_wiping_unchecked())
}

/// [`derive()`](fn@derive) after the rules of `policy`: [`crate::policy::Alg::Pkcs12Kdf`] allowed, and the salt, the iteration count
/// and the output length at least the policy's minima.
///
/// # Errors
///
/// [`Error::Policy`] for a refusal; otherwise as [`derive()`](fn@derive).
pub fn derive_under_policy<H: Hash>(
    id: u8,
    password: &[u8],
    salt: &[u8],
    iterations: u64,
    out: &mut [u8],
    policy: &crate::policy::Policy,
) -> Result<(), Error> {
    policy.check_kdf(
        crate::policy::Alg::Pkcs12Kdf,
        salt.len(),
        iterations,
        out.len(),
    )?;
    derive::<H>(id, password, salt, iterations, out)
}

/// [`mac()`](fn@mac) after the rules of `policy`: [`crate::policy::Alg::Pkcs12Kdf`] allowed, `H` in `mac_hashes`, and the
/// salt, the iteration count (an untrusted PFX names its own: `kdf_max_iterations` bounds the work) and the key length
/// `H::OUTPUT_LEN` within the policy's limits.
///
/// # Errors
///
/// [`Error::Policy`] for a refusal; otherwise as [`mac()`](fn@mac).
pub fn mac_under_policy<H: Hash>(
    password: &[u8],
    salt: &[u8],
    iterations: u64,
    data: &[u8],
    policy: &crate::policy::Policy,
) -> Result<Digest, Error> {
    policy.check_kdf(
        crate::policy::Alg::Pkcs12Kdf,
        salt.len(),
        iterations,
        H::OUTPUT_LEN,
    )?;
    policy.check_mac_hash_type::<H>()?;
    mac::<H>(password, salt, iterations, data)
}

#[cfg(all(test, feature = "sha2"))]
mod tests {
    use super::*;
    use crate::sha2::Sha256;

    /// The password string of RFC 7292 B.1: "Beavis" is 14 octets with the terminator.
    #[test]
    fn beavis() {
        assert_eq!(
            BmpPassword::new("Beavis").as_bytes(),
            [0, 0x42, 0, 0x65, 0, 0x61, 0, 0x76, 0, 0x69, 0, 0x73, 0, 0]
        );
    }

    /// `I`, `D` and `B` are guards that hold secret data when they drop, and `A` is another: four per call, plus one
    /// for the encoded password in the test.
    #[test]
    fn working_buffers_are_wiped() {
        let before = ct::observe::nonzero_drops();
        let mut out = [0u8; 40];
        derive::<Sha256>(ID_KEY, b"pw", b"salt", 3, &mut out).unwrap();
        // I, D, B (non-zero after the first of two blocks), A
        assert_eq!(ct::observe::nonzero_drops() - before, 4);
    }

    /// A refused call holds no secret.
    #[test]
    fn a_refused_call_holds_no_secret() {
        let before = ct::observe::drops();
        assert!(derive::<Sha256>(ID_KEY, b"pw", b"salt", 0, &mut [0u8; 8]).is_err());
        assert_eq!(ct::observe::drops() - before, 0);
    }
}
