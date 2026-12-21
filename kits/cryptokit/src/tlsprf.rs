//! The TLS pseudorandom functions that are a function of a hash: the TLS 1.2 `PRF` of RFC 5246 section 5 (`P_hash` over
//! one HMAC, any hash a cipher suite names) and the TLS 1.0 and 1.1 `PRF` of RFC 2246 section 5 (`P_MD5` of the first
//! half of the secret XOR `P_SHA-1` of the second half).
//!
//! Only the generic construction is here. The labels (`"master secret"`, `"key expansion"`, `"extended master
//! secret"`), the seed order and the choice of hash per cipher suite are the protocol's and stay in `tlskit`; so does
//! the TLS 1.3 `HKDF-Expand-Label` of RFC 8446 section 7.1, which is `hkdf::expand` under the protocol's
//! `HkdfLabel` structure and `"tls13 "` prefix. RFC 4346 (TLS 1.1) section 5 was not read: the 1.1 function is taken to
//! be the 1.0 one, which is what its text says in the sources the crate's notes carry, and is unverified here.
//!
//! In the FIPS mode `prf_tls12` runs its self-test first and takes SHA-256, SHA-384 and SHA-512 only (SP 800-135 Rev. 1
//! section 4.2.2); `p_hash`, the same function, is gated alike; the TLS 1.0 and 1.1 PRF is refused.

#![allow(
    clippy::doc_markdown,
    reason = "algorithm and standard names (BLAKE2b, KMAC128, prf+, PBKDF2) are prose, not code"
)]

use crate::ct;
use crate::error::Error;
use crate::hash::Hash;
use crate::hmac::Hmac;

/// The TLS 1.2 PRF in the FIPS mode: SP 800-135 Rev. 1 section 4.2.2 approves it with HMAC over SHA-256, SHA-384 or
/// SHA-512, in the context of TLS; IG 10.3.A Note20 asks for its own self-test. The TLS 1.0 and 1.1 PRF (`P_MD5` and
/// `P_SHA-1`) and any other hash are refused.
#[allow(
    clippy::unnecessary_wraps,
    unused_variables,
    clippy::extra_unused_type_parameters,
    reason = "without the `fips-mode` feature there is nothing to refuse"
)]
fn gate<H: Hash>(secret_len: usize) -> Result<(), Error> {
    #[cfg(feature = "fips-mode")]
    {
        crate::fips::restrict(
            H::MODULE_HASH.is_some()
                && matches!((H::OUTPUT_LEN, H::BLOCK_LEN), (32, 64) | (48 | 64, 128)),
            "FIPS mode: the TLS 1.2 PRF is approved with SHA-256, SHA-384 or SHA-512 (SP 800-135 Rev. 1 section 4.2.2)",
        )?;
        crate::fips::restrict(
            secret_len >= 14,
            "FIPS mode: the TLS secret is the key of an HMAC, at least 112 bits (SP 800-131A r2 section 10)",
        )?;
        crate::fips::require(H::MODULE_HASH.map_or(&[], |hash| hash.0))?;
        #[cfg(feature = "sha2")]
        crate::fips::require(crate::fips::needs::TLS12_PRF)?;
        #[cfg(not(feature = "sha2"))]
        crate::fips::restrict(
            false,
            "FIPS mode: this build has no self-test of the TLS PRF (it needs `sha2`)",
        )?;
    }
    Ok(())
}

#[allow(
    clippy::unnecessary_wraps,
    reason = "without the `fips-mode` feature there is nothing to refuse"
)]
fn refuse_in_fips_mode() -> Result<(), Error> {
    #[cfg(feature = "fips-mode")]
    crate::fips::restrict(
        false,
        "FIPS mode: the TLS 1.0 and 1.1 PRF and P_hash alone are not approved (SP 800-135 Rev. 1 section 4.2)",
    )?;
    Ok(())
}

/// `P_hash (secret, seed)` of RFC 5246 section 5, with the seed given as the concatenation of `seed`: `out` is filled with
/// `HMAC (secret, A(1) + seed) + HMAC (secret, A(2) + seed) + ...`, `A(0) = seed`, `A(i) = HMAC (secret, A(i-1))`.
/// RFC 2246 section 5 defines the same function for MD5 and SHA-1.
///
/// # Errors
///
/// [`Error::Fips`] in the FIPS mode, as for [`prf_tls12`].
pub fn p_hash<H: Hash>(secret: &[u8], seed: &[&[u8]], out: &mut [u8]) -> Result<(), Error> {
    gate::<H>(secret.len())?;
    p_hash_unchecked::<H>(secret, seed, out);
    Ok(())
}

fn p_hash_unchecked<H: Hash>(secret: &[u8], seed: &[&[u8]], out: &mut [u8]) {
    let keyed = Hmac::<H>::new_unchecked(secret);
    // A(1) = HMAC (secret, A(0)), A(0) = seed
    let mut m = keyed.clone();
    for s in seed {
        m.update(s);
    }
    let mut a = m.finalize_wiping_unchecked();
    for chunk in out.chunks_mut(H::OUTPUT_LEN) {
        let mut m = keyed.clone();
        m.update(a.as_bytes());
        for s in seed {
            m.update(s);
        }
        let t = m.finalize_wiping_unchecked();
        chunk.copy_from_slice(&t.as_bytes()[..chunk.len()]);
        let mut m = keyed.clone();
        m.update(a.as_bytes());
        a = m.finalize_wiping_unchecked();
    }
}

/// The TLS 1.2 `PRF (secret, label, seed) = P_<hash> (secret, label + seed)` (RFC 5246 section 5). The label is the
/// ASCII string as it is, with no length octet and no trailing null; the seed is the concatenation of `seed`.
///
/// # Errors
///
/// [`Error::Fips`] in the FIPS mode for a hash other than SHA-256, SHA-384 and SHA-512 of this crate, a secret under 14
/// octets, or a failed self-test.
pub fn prf_tls12<H: Hash>(
    secret: &[u8],
    label: &[u8],
    seed: &[&[u8]],
    out: &mut [u8],
) -> Result<(), Error> {
    gate::<H>(secret.len())?;
    prf_tls12_unchecked::<H>(secret, label, seed, out);
    Ok(())
}

/// [`prf_tls12`] without the gate of the FIPS mode: for that mode's own self-test.
pub(crate) fn prf_tls12_unchecked<H: Hash>(
    secret: &[u8],
    label: &[u8],
    seed: &[&[u8]],
    out: &mut [u8],
) {
    let mut parts: alloc::vec::Vec<&[u8]> = alloc::vec::Vec::with_capacity(seed.len() + 1);
    parts.push(label);
    parts.extend_from_slice(seed);
    p_hash_unchecked::<H>(secret, &parts, out);
}

/// The TLS 1.0 and 1.1 `PRF (secret, label, seed) = P_MD5 (S1, label + seed) XOR P_SHA-1 (S2, label + seed)` (RFC 2246
/// section 5), with `A` the MD5 and `B` the SHA-1 type of this crate. The secret is split in two halves of
/// `ceil (length / 2)` octets each, `S1` the first and `S2` the last, which share one octet when the length is odd.
///
/// # Errors
///
/// [`Error::Fips`] in the FIPS mode.
pub fn prf_tls10<A: Hash, B: Hash>(
    secret: &[u8],
    label: &[u8],
    seed: &[&[u8]],
    out: &mut [u8],
) -> Result<(), Error> {
    refuse_in_fips_mode()?;
    let half = secret.len().div_ceil(2);
    let (s1, s2) = (&secret[..half], &secret[secret.len() - half..]);
    let mut parts: alloc::vec::Vec<&[u8]> = alloc::vec::Vec::with_capacity(seed.len() + 1);
    parts.push(label);
    parts.extend_from_slice(seed);
    p_hash_unchecked::<A>(s1, &parts, out);
    let mut other = ct::Secret::new(alloc::vec![0u8; out.len()]);
    p_hash_unchecked::<B>(s2, &parts, &mut other);
    for (o, x) in out.iter_mut().zip(other.iter()) {
        *o ^= x;
    }
    Ok(())
}

/// [`prf_tls12`] after the rules of `policy`: [`crate::policy::Alg::Kbkdf`] allowed and the hash in `mac_hashes`.
///
/// # Errors
///
/// [`Error::Policy`] for a refusal; otherwise as [`prf_tls12`].
pub fn prf_tls12_under_policy<H: Hash>(
    secret: &[u8],
    label: &[u8],
    seed: &[&[u8]],
    out: &mut [u8],
    policy: &crate::policy::Policy,
) -> Result<(), Error> {
    policy.check_alg(crate::policy::Alg::Kbkdf)?;
    policy.check_mac_hash_type::<H>()?;
    prf_tls12::<H>(secret, label, seed, out)
}

#[cfg(all(test, feature = "sha2", feature = "sha1", feature = "md5"))]
mod tests {
    use super::*;
    use crate::md5::Md5;
    use crate::sha1::Sha1;
    use crate::sha2::Sha256;

    /// The second stream of the TLS 1.0 PRF, which is a secret as much as the output, is a guard; the TLS 1.2 PRF
    /// writes straight into the caller's buffer and holds no other buffer.
    #[test]
    fn the_second_stream_of_the_tls10_prf_is_wiped() {
        let before = ct::observe::nonzero_drops();
        prf_tls10::<Md5, Sha1>(b"secret", b"label", &[b"seed"], &mut [0u8; 104]).unwrap();
        assert_eq!(ct::observe::nonzero_drops() - before, 1);
        let before = ct::observe::drops();
        prf_tls12::<Sha256>(b"secret", b"label", &[b"seed"], &mut [0u8; 104]).unwrap();
        assert_eq!(ct::observe::drops() - before, 0);
    }
}
