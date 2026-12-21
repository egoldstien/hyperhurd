//! PBKDF2 (RFC 8018 section 5.2, SP 800-132 section 5.3) over HMAC with any [`Hash`] of the crate, and PBKDF1
//! (RFC 8018 section 5.1) over any hash (MD2, MD5 and SHA-1 are what the RFC names).
//!
//! `DK = T_1 || T_2 || ...`, `T_i = U_1 xor ... xor U_c`, `U_1 = PRF (P, S || INT (i))`, `U_j = PRF (P, U_(j-1))`, with
//! `INT (i)` four octets, most significant first. The derived key may be up to `(2^32 - 1) * hLen` octets; an
//! iteration count is any positive 64-bit integer: **this module sets no floor and no cap on the iteration count, the
//! salt or the key length**, which are a deployment's choice ([`pbkdf2_under_policy`] applies a
//! [`crate::policy::Policy`]; SP 800-132 asks for 1000 iterations "recommended", a 128-bit salt and a key of at least
//! 112 bits). An empty password, an empty salt and an empty `out` are accepted (the last derives nothing).
//!
//! The password goes into one HMAC keying (hashed first when longer than the block) and the intermediate values `U_j` and
//! `T_i` are held in guards that are wiped, as is every hash state (`hmac`). The time depends on the iteration
//! count, the lengths and nothing else. In the FIPS mode PBKDF2 runs its self-test first (SP 800-132 approves it over an
//! approved hash) and refuses a salt under 128 bits and a key under 112 (SP 800-132 sections 5.1 and 5), or a hash that
//! is not this crate's own approved one; PBKDF1 is refused (not approved).
//!
//! <!-- example: pbkdf2 rfc7914 11 -->
//! # Example
//!
//! PBKDF2-HMAC-SHA-256 with the first vector of RFC 7914 section 11 (password `passwd`, salt `salt`, one iteration, 64
//! octets). The example needs the `sha2` feature as well. Real passwords want far more iterations; the policy layer can
//! refuse a count that is too low (`crate::policy`).
//!
//! ```
//! # #[cfg(feature = "sha2")]
//! # {
//! use cryptokit::pbkdf2::pbkdf2;
//! use cryptokit::sha2::Sha256;
//! # fn hex(s: &str) -> Vec<u8> {
//! #     let digits: Vec<u8> = s.bytes().filter(u8::is_ascii_hexdigit).collect();
//! #     digits
//! #         .chunks(2)
//! #         .map(|p| u8::from_str_radix(core::str::from_utf8(p).unwrap(), 16).unwrap())
//! #         .collect()
//! # }
//!
//! let mut dk = [0u8; 64];
//! pbkdf2::<Sha256>(b"passwd", b"salt", 1, &mut dk).unwrap();
//! assert_eq!(
//!     dk.to_vec(),
//!     hex("55ac046e56e3089fec1691c22544b605 f94185216dde0465e68b9d57c20dacbc
//!          49ca9cccf179b645991664b39d77ef31 7c71b845b1e30bd509112041d3a19783")
//! );
//! # }
//! ```

#![allow(
    clippy::doc_markdown,
    reason = "algorithm and standard names (BLAKE2b, KMAC128, prf+, PBKDF2) are prose, not code"
)]

use crate::ct;
use crate::error::Error;
use crate::hash::{Hash, MAX_OUTPUT_LEN};
use crate::hmac::Hmac;

/// PBKDF2 with HMAC over `H`: fills `out` with `DK` for `password`, `salt` and `iterations`.
///
/// # Errors
///
/// [`Error::Invalid`] for 0 iterations, [`Error::TooLong`] when `out` is longer than `(2^32 - 1)` hash outputs,
/// [`Error::Fips`] in the FIPS mode for a salt under 16 octets, a key under 14, a hash that is not an approved one of
/// this crate, or a failed self-test.
pub fn pbkdf2<H: Hash>(
    password: &[u8],
    salt: &[u8],
    iterations: u64,
    out: &mut [u8],
) -> Result<(), Error> {
    #[cfg(feature = "fips-mode")]
    gate::<H>(salt, out.len())?;
    pbkdf2_unchecked::<H>(password, salt, iterations, out)
}

/// The refusals and self-tests of the FIPS mode for PBKDF2 (SP 800-132, IG 10.3.A item 8). The iteration count is a
/// deployment's choice (section 5.2 only recommends 1000), as is the password's length.
#[cfg(feature = "fips-mode")]
fn gate<H: Hash>(salt: &[u8], out_len: usize) -> Result<(), Error> {
    crate::fips::restrict(
        H::MODULE_HASH.is_some(),
        "FIPS mode: PBKDF2 needs an approved hash of this crate",
    )?;
    crate::fips::restrict(
        salt.len() >= 16,
        "FIPS mode: a PBKDF2 salt is at least 128 bits (SP 800-132 section 5.1)",
    )?;
    crate::fips::restrict(
        out_len >= 14,
        "FIPS mode: a PBKDF2 master key is at least 112 bits (SP 800-132 section 5)",
    )?;
    crate::fips::require(H::MODULE_HASH.map_or(&[], |hash| hash.0))?;
    #[cfg(feature = "sha2")]
    crate::fips::require(crate::fips::needs::PBKDF2)?;
    #[cfg(not(feature = "sha2"))]
    crate::fips::restrict(
        false,
        "FIPS mode: this build has no self-test of PBKDF2 (it needs `sha2`)",
    )?;
    Ok(())
}

/// [`pbkdf2`] without the gate of the FIPS mode: for that mode's own self-test.
pub(crate) fn pbkdf2_unchecked<H: Hash>(
    password: &[u8],
    salt: &[u8],
    iterations: u64,
    out: &mut [u8],
) -> Result<(), Error> {
    if iterations == 0 {
        return Err(Error::Invalid("PBKDF2 needs at least one iteration"));
    }
    let h = H::OUTPUT_LEN;
    if (out.len().div_ceil(h) as u64) > u64::from(u32::MAX) {
        return Err(Error::TooLong("PBKDF2 derived key too long"));
    }
    let keyed = Hmac::<H>::new_unchecked(password);
    for (i, chunk) in (1u32..).zip(out.chunks_mut(h)) {
        let mut m = keyed.clone();
        m.update(salt);
        m.update(&i.to_be_bytes());
        let mut u = m.finalize_wiping_unchecked();
        let mut t = ct::Secret::new([0u8; MAX_OUTPUT_LEN]);
        t[..h].copy_from_slice(u.as_bytes());
        for _ in 1..iterations {
            let mut m = keyed.clone();
            m.update(u.as_bytes());
            u = m.finalize_wiping_unchecked();
            for (a, b) in t[..h].iter_mut().zip(u.as_bytes()) {
                *a ^= b;
            }
        }
        chunk.copy_from_slice(&t[..chunk.len()]);
    }
    Ok(())
}

/// [`pbkdf2`] after the rules of `policy`: [`crate::policy::Alg::Pbkdf2`] allowed, `H` in `mac_hashes`, and the salt, the
/// iteration count and the key length at or over the policy's minima.
///
/// # Errors
///
/// [`Error::Policy`] for a refusal; otherwise as [`pbkdf2`].
pub fn pbkdf2_under_policy<H: Hash>(
    password: &[u8],
    salt: &[u8],
    iterations: u64,
    out: &mut [u8],
    policy: &crate::policy::Policy,
) -> Result<(), Error> {
    policy.check_kdf(
        crate::policy::Alg::Pbkdf2,
        salt.len(),
        iterations,
        out.len(),
    )?;
    policy.check_mac_hash_type::<H>()?;
    pbkdf2::<H>(password, salt, iterations, out)
}

/// PBKDF1 (RFC 8018 section 5.1): `T_1 = Hash (P || S)`, `T_j = Hash (T_(j-1))`, `DK` the first `out.len()` octets of
/// `T_c`. `H` is MD2, MD5 or SHA-1 in the RFC; any hash of the crate works.
///
/// # Errors
///
/// [`Error::Invalid`] for 0 iterations, [`Error::TooLong`] when `out` is longer than the hash output,
/// [`Error::Fips`] in the FIPS mode.
pub fn pbkdf1<H: Hash>(
    password: &[u8],
    salt: &[u8],
    iterations: u64,
    out: &mut [u8],
) -> Result<(), Error> {
    #[cfg(feature = "fips-mode")]
    crate::fips::restrict(false, "FIPS mode: PBKDF1 is not an approved function")?;
    if iterations == 0 {
        return Err(Error::Invalid("PBKDF1 needs at least one iteration"));
    }
    if out.len() > H::OUTPUT_LEN {
        return Err(Error::TooLong("PBKDF1 derived key longer than the hash"));
    }
    let mut hash = H::new();
    hash.update(password);
    hash.update(salt);
    let mut t = hash.finalize_reset();
    for _ in 1..iterations {
        hash.update(t.as_bytes());
        t = hash.finalize_reset();
    }
    out.copy_from_slice(&t.as_bytes()[..out.len()]);
    Ok(())
}

#[cfg(all(test, feature = "sha2"))]
mod tests {
    use super::*;
    use crate::sha2::Sha256;

    /// The accumulator `T_i` of each block is a guard that holds a non-zero value when it is wiped: three blocks, three
    /// guards. (Removing the guard from `pbkdf2` makes this fail: 0 instead of 3.)
    #[test]
    fn the_accumulator_of_each_block_is_wiped() {
        let before = ct::observe::nonzero_drops();
        let mut out = [0u8; 70];
        pbkdf2::<Sha256>(b"password", b"salt", 2, &mut out).unwrap();
        assert_eq!(ct::observe::nonzero_drops() - before, 3);
    }

    /// An error path wipes nothing and holds nothing.
    #[test]
    fn a_refused_call_holds_no_secret() {
        let before = ct::observe::drops();
        assert!(pbkdf2::<Sha256>(b"p", b"s", 0, &mut [0u8; 4]).is_err());
        assert_eq!(ct::observe::drops() - before, 0);
    }
}
