//! The ANSI X9.63 key-derivation function (SEC 1 section 3.6.1): `KM(i) = Hash (Z || INT32 (i) || SharedInfo)`, the blocks
//! concatenated for `i` = 1, 2, ... and the leftmost octets taken. It is the KDF of ECDH in CMS (RFC 3278, RFC 5753,
//! RFC 8418 `ANSI-X9.63-KDF`) and of the SEC 1 schemes.
//!
//! What was read: RFC 8418 section 2.1 (the three inputs `K`, the iteration counter "starting with one" as a 32-bit number
//! "in network byte order", and `DER(ECC-CMS-SharedInfo)`; `KM(i) = Hash(K || INT32(counter=i) || DER(ECC-CMS-SharedInfo))`;
//! "the leftmost portion of the result is used as the pairwise key-encryption key"), RFC 5753 section 7.2 (the
//! `ECC-CMS-SharedInfo` structure, [`ecc_cms_shared_info`]) and NIST SP 800-135 Rev. 1 section 5.1 (a counter that follows
//! `Z`, as opposed to the counter of SP 800-56A and B that precedes it, and the conditions under which the KDF is approved).
//! SEC 1 itself is in no served corpus; the formula above is RFC 8418's restatement of its section 3.6.1, and the
//! byte layout is agreed with OpenSSL's `X963KDF` (also reachable there as `X942KDF-CONCAT`) over every hash and many
//! lengths (`tests/data/ossl_x9kdf.tsv`, oracle data and not a source of constants). The limit of the output, `hashlen *
//! (2^32 - 1)` octets, is SEC 1's counter range; it is [`Error::TooLong`] here.
//!
//! The hash is any [`Hash`] of the crate: which are acceptable is a [`crate::policy::Policy`] matter (`Alg::X963Kdf`,
//! `mac_hashes`). `SharedInfo` is public input, not a secret; `Z` is held only inside the hash.
//!
//! # FIPS mode
//!
//! NIST SP 800-135 Rev. 1 section 5.1 approves a hash-based KDF of ANS X9.63 "when" it runs in the context of an ANS X9.63 (or
//! X9.42) key-agreement scheme, with a hash of FIPS 180 whose strength meets the keys it makes. The module cannot see the
//! scheme; the mode checks the other two: the hash is an approved one of this crate (its self-test runs first), the shared
//! secret is at least 112 bits, and the KDF has its own known-answer test (`selftest::kdf_x963`: **no published vector**;
//! the expected value is computed with Python's `hashlib` from the formula above and agrees with OpenSSL).

use crate::error::Error;
use crate::hash::Hash;
use crate::x9der::{len_octets, push_explicit_octets, push_tlv};
use alloc::vec::Vec;

/// In the FIPS mode: an approved hash of this crate, a shared secret of at least 112 bits, and the self-tests (the hash, then
/// the KDF's own). Without the mode there is nothing to refuse.
#[allow(
    clippy::unnecessary_wraps,
    unused_variables,
    clippy::extra_unused_type_parameters,
    reason = "without the `fips-mode` feature there is nothing to refuse"
)]
fn gate<H: Hash>(z: &[u8]) -> Result<(), Error> {
    #[cfg(feature = "fips-mode")]
    {
        crate::fips::restrict(
            H::MODULE_HASH.is_some(),
            "FIPS mode: the X9.63 KDF needs an approved hash of this crate",
        )?;
        crate::fips::restrict(
            z.len() >= 14,
            "FIPS mode: the shared secret Z of the X9.63 KDF is at least 112 bits",
        )?;
        crate::fips::require(H::MODULE_HASH.map_or(&[], |hash| hash.0))?;
        crate::fips::require(crate::fips::needs::KDF_X963)?;
    }
    Ok(())
}

/// Fills `out` with the X9.63 derivation of `z` and `shared_info`: `Hash (Z || INT32 (i) || SharedInfo)` for `i` = 1, 2, ...
/// concatenated, the leftmost `out.len ()` octets. `Z` may be any length (the hash takes any input); `shared_info` may be
/// empty.
///
/// # Errors
///
/// [`Error::Invalid`] for an empty `out`; [`Error::TooLong`] when `out` needs more than `2^32 - 1` blocks;
/// [`Error::Fips`] in the FIPS mode (an hash that is not approved, `z` under 112 bits).
pub fn derive<H: Hash>(z: &[u8], shared_info: &[u8], out: &mut [u8]) -> Result<(), Error> {
    gate::<H>(z)?;
    derive_unchecked::<H>(z, shared_info, out)
}

/// [`derive()`] without the gate of the FIPS mode: for that mode's own self-test.
pub(crate) fn derive_unchecked<H: Hash>(
    z: &[u8],
    shared_info: &[u8],
    out: &mut [u8],
) -> Result<(), Error> {
    if out.is_empty() {
        return Err(Error::Invalid("X9.63 derives at least one octet"));
    }
    if (out.len().div_ceil(H::OUTPUT_LEN) as u64) > u64::from(u32::MAX) {
        return Err(Error::TooLong("X9.63 output over 2^32 - 1 blocks"));
    }
    for (counter, chunk) in (1u32..).zip(out.chunks_mut(H::OUTPUT_LEN)) {
        let mut h = H::new();
        h.update(z);
        h.update(&counter.to_be_bytes());
        h.update(shared_info);
        let d = h.finalize_reset();
        chunk.copy_from_slice(&d.as_bytes()[..chunk.len()]);
    }
    Ok(())
}

/// [`derive()`] after the rules of `policy`: [`crate::policy::Alg::X963Kdf`] allowed, `H` in `mac_hashes`, and the output at
/// least `kdf_min_output_len` and at most `kdf_max_output_len` octets.
///
/// # Errors
///
/// [`Error::Policy`] for a refusal; otherwise as [`derive()`].
pub fn derive_under_policy<H: Hash>(
    z: &[u8],
    shared_info: &[u8],
    out: &mut [u8],
    policy: &crate::policy::Policy,
) -> Result<(), Error> {
    policy.check_mac_hash_type::<H>()?;
    policy.check_kdf(
        crate::policy::Alg::X963Kdf,
        policy.kdf_min_salt_len,
        policy.kdf_min_iterations,
        out.len(),
    )?;
    derive::<H>(z, shared_info, out)
}

/// The DER `ECC-CMS-SharedInfo` of RFC 5753 section 7.2, the `SharedInfo` of ECDH in CMS:
///
/// ```text
/// ECC-CMS-SharedInfo ::= SEQUENCE {
///   keyInfo         AlgorithmIdentifier,
///   entityUInfo [0] EXPLICIT OCTET STRING OPTIONAL,
///   suppPubInfo [2] EXPLICIT OCTET STRING }
/// ```
///
/// `key_info` is the complete DER `AlgorithmIdentifier` of the key-encryption algorithm (RFC 5753: "3DES wrap has NULL
/// parameters while the AES wraps have absent parameters"); it is checked to be one DER `SEQUENCE` and is copied as it is.
/// `entity_u_info` is the originator's `ukm`. `kek_bits` is the length of the key to derive in bits, written as the 32-bit
/// number of `suppPubInfo` ("for AES-256 it would be 00 00 01 00").
///
/// # Errors
///
/// [`Error::Invalid`] when `key_info` is not exactly one DER `SEQUENCE` with a definite length.
pub fn ecc_cms_shared_info(
    key_info: &[u8],
    entity_u_info: Option<&[u8]>,
    kek_bits: u32,
) -> Result<Vec<u8>, Error> {
    check_sequence(key_info)?;
    let mut body = Vec::with_capacity(key_info.len() + entity_u_info.map_or(0, <[u8]>::len) + 16);
    body.extend_from_slice(key_info);
    if let Some(ukm) = entity_u_info {
        push_explicit_octets(&mut body, 0, ukm);
    }
    push_explicit_octets(&mut body, 2, &kek_bits.to_be_bytes());
    let mut out = Vec::with_capacity(body.len() + 1 + len_octets(body.len()));
    push_tlv(&mut out, 0x30, &body);
    Ok(out)
}

/// `der` is exactly one definite-length DER `SEQUENCE` (`0x30`).
fn check_sequence(der: &[u8]) -> Result<(), Error> {
    const BAD: &str = "keyInfo is not one DER SEQUENCE";
    let [0x30, first, rest @ ..] = der else {
        return Err(Error::Invalid(BAD));
    };
    let (len, header) = if *first < 0x80 {
        (usize::from(*first), 2)
    } else {
        let n = usize::from(*first & 0x7f);
        if n == 0 || n > core::mem::size_of::<usize>() || rest.len() < n {
            return Err(Error::Invalid(BAD));
        }
        let len = rest[..n]
            .iter()
            .fold(0usize, |a, &b| (a << 8) | usize::from(b));
        (len, 2 + n)
    };
    // `header + len` can overflow for a hostile length; `len` is public input, so a checked sum costs nothing
    if header.checked_add(len) == Some(der.len()) {
        Ok(())
    } else {
        Err(Error::Invalid(BAD))
    }
}
