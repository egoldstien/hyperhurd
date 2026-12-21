//! HKDF (RFC 5869): extract and expand. Protocol labels built on it stay with the protocol.
//!
//! <!-- example: hkdf rfc5869 a1 -->
//! # Example
//!
//! HKDF-SHA-256, RFC 5869 appendix A.1 (test case 1): extract, then expand 42 octets. The example needs the `sha2` feature
//! as well.
//!
//! ```
//! # #[cfg(feature = "sha2")]
//! # {
//! use cryptokit::hkdf::{expand, extract};
//! use cryptokit::sha2::Sha256;
//! # fn hex(s: &str) -> Vec<u8> {
//! #     let digits: Vec<u8> = s.bytes().filter(u8::is_ascii_hexdigit).collect();
//! #     digits
//! #         .chunks(2)
//! #         .map(|p| u8::from_str_radix(core::str::from_utf8(p).unwrap(), 16).unwrap())
//! #         .collect()
//! # }
//!
//! let ikm = [0x0b_u8; 22];
//! let salt = hex("000102030405060708090a0b0c");
//! let info = hex("f0f1f2f3f4f5f6f7f8f9");
//!
//! let prk = extract::<Sha256>(&salt, &ikm);
//! assert_eq!(
//!     prk.as_bytes(),
//!     &hex("077709362c2e32df0ddc3f0dc47bba63 90b6c73bb50f9c3122ec844ad7c2b3e5")[..]
//! );
//!
//! let mut okm = [0u8; 42];
//! expand::<Sha256>(prk.as_bytes(), &info, &mut okm).unwrap();
//! assert_eq!(
//!     okm.to_vec(),
//!     hex("3cb25f25faacd57a90434f64d0362f2a 2d2d0a90cf1a5a4c5db02d56ecc4c5bf 34007208d5b887185865")
//! );
//! # }
//! ```

use crate::error::Error;
use crate::hash::{Digest, Hash};
use crate::hmac::Hmac;

/// HKDF-Extract (RFC 5869, section 2.2): `PRK = HMAC-Hash(salt, IKM)`.
///
/// An empty salt is the same as a salt of `Hash::OUTPUT_LEN` zero octets, because HMAC zero-pads
/// its key; this is the behaviour RFC 5869 asks for when no salt is provided.
#[must_use]
pub fn extract<H: Hash>(salt: &[u8], ikm: &[u8]) -> Digest {
    #[cfg(feature = "fips-mode")]
    match H::MODULE_HASH {
        Some(hash) => crate::fips::assert(hash.0),
        None => crate::fips::forbid("FIPS mode: HKDF needs an approved hash of this crate"),
    }
    #[cfg(feature = "fips-mode")]
    crate::fips::forbid_unless(
        ikm.len() >= 14,
        "FIPS mode: HKDF input keying material is at least 112 bits",
    );
    #[cfg(feature = "fips-mode")]
    crate::fips::assert(crate::fips::needs::HKDF);
    extract_unchecked::<H>(salt, ikm)
}

/// [`extract`] without the gate of the FIPS mode: for that mode's own self-tests and checks.
pub(crate) fn extract_unchecked<H: Hash>(salt: &[u8], ikm: &[u8]) -> Digest {
    let mut hmac = Hmac::<H>::new_unchecked(salt);
    hmac.update(ikm);
    hmac.finalize_wiping_unchecked()
}

/// HKDF-Expand (RFC 5869, section 2.3): fill `okm` with output keying material.
///
/// Any `prk` length is accepted, an empty one included: HMAC takes a key of any length, and some protocols feed HKDF a
/// key shorter than the hash output. RFC 5869 section 2.3 lists the input as "a pseudorandom key of at least `HashLen`
/// octets"; that floor is a policy ([`expand_under_policy`], `Policy::hkdf_prk_at_least_hash_len`), and the `fips-mode`
/// feature enforces it.
///
/// # Errors
///
/// [`Error::TooLong`] when `okm` is longer than 255 times the hash output; in the FIPS mode [`Error::Fips`] when `prk` is
/// shorter than the hash output.
pub fn expand<H: Hash>(prk: &[u8], info: &[u8], okm: &mut [u8]) -> Result<(), Error> {
    #[cfg(feature = "fips-mode")]
    crate::fips::restrict(
        H::MODULE_HASH.is_some(),
        "FIPS mode: HKDF needs an approved hash of this crate",
    )?;
    #[cfg(feature = "fips-mode")]
    crate::fips::require(H::MODULE_HASH.map_or(&[], |hash| hash.0))?;
    #[cfg(feature = "fips-mode")]
    crate::fips::require(crate::fips::needs::HKDF)?;
    #[cfg(feature = "fips-mode")]
    crate::fips::restrict(
        prk.len() >= H::OUTPUT_LEN,
        "FIPS mode: the HKDF-Expand key is at least HashLen octets (RFC 5869 section 2.3)",
    )?;
    expand_unchecked::<H>(prk, info, okm)
}

/// [`expand`] after the rules of `policy`: [`crate::policy::Alg::Hkdf`] allowed, the hash in `mac_hashes` and the key at
/// least `hkdf_min_prk_len` octets (and at least the hash output when `hkdf_prk_at_least_hash_len` is set: RFC 5869
/// section 2.3).
///
/// # Errors
///
/// [`Error::Policy`] for a refusal; otherwise as [`expand`].
pub fn expand_under_policy<H: Hash>(
    prk: &[u8],
    info: &[u8],
    okm: &mut [u8],
    policy: &crate::policy::Policy,
) -> Result<(), Error> {
    policy.check_alg(crate::policy::Alg::Hkdf)?;
    policy.check_mac_hash_type::<H>()?;
    policy.check_hkdf_prk(prk.len(), H::OUTPUT_LEN)?;
    expand::<H>(prk, info, okm)
}

/// [`extract`] after the rules of `policy`: [`crate::policy::Alg::Hkdf`] allowed and the hash in `mac_hashes`.
///
/// # Errors
///
/// [`Error::Policy`] for a refusal.
pub fn extract_under_policy<H: Hash>(
    salt: &[u8],
    ikm: &[u8],
    policy: &crate::policy::Policy,
) -> Result<Digest, Error> {
    policy.check_alg(crate::policy::Alg::Hkdf)?;
    policy.check_mac_hash_type::<H>()?;
    Ok(extract::<H>(salt, ikm))
}

/// [`expand`] without the gate of the FIPS mode: for that mode's own self-tests and checks.
pub(crate) fn expand_unchecked<H: Hash>(
    prk: &[u8],
    info: &[u8],
    okm: &mut [u8],
) -> Result<(), Error> {
    if okm.len() > 255 * H::OUTPUT_LEN {
        return Err(Error::TooLong("HKDF output exceeds 255 hash blocks"));
    }
    let keyed = Hmac::<H>::new_unchecked(prk);
    let mut prev: Option<Digest> = None;
    for (counter, chunk) in (1u8..=255).zip(okm.chunks_mut(H::OUTPUT_LEN)) {
        let mut m = keyed.clone();
        if let Some(t) = &prev {
            m.update(t.as_bytes());
        }
        m.update(info);
        m.update(&[counter]);
        let t = m.finalize_wiping_unchecked();
        chunk.copy_from_slice(&t.as_bytes()[..chunk.len()]);
        prev = Some(t);
    }
    Ok(())
}
