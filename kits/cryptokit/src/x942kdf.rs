//! The ASN.1 key-derivation function of ANSI X9.42, in the form RFC 2631 section 2.1.2 gives it for Diffie-Hellman in CMS
//! (RFC 3370, RFC 3565): `KM(i) = Hash (ZZ || OtherInfo(i))` for `i` = 1, 2, ..., where `OtherInfo(i)` is the DER encoding of
//!
//! ```text
//! OtherInfo ::= SEQUENCE {
//!   keyInfo      KeySpecificInfo,
//!   partyAInfo   [0] OCTET STRING OPTIONAL,
//!   suppPubInfo  [2] OCTET STRING }
//! KeySpecificInfo ::= SEQUENCE {
//!   algorithm OBJECT IDENTIFIER,
//!   counter   OCTET STRING SIZE (4..4) }
//! ```
//!
//! with **explicit** tagging, `counter` the 32-bit big-endian block number starting at 1 (inside `keyInfo`, unlike
//! `crate::x963kdf`, where it follows `Z`), `algorithm` the object identifier of the key-wrap algorithm the key is for
//! (not an `AlgorithmIdentifier`), `partyAInfo` the sender's random `ukm`, and `suppPubInfo` the length of the generated key
//! in bits as 32 bits in network order (RFC 2631: "for 3DES it would be the byte sequence 00 00 00 C0"; [`key_bits`]).
//!
//! What was read: RFC 2631 section 2.1.2 (all of the above, and erratum 5897's parenthesised `SIZE`; its remark that the
//! `partyAInfo` "MUST contain 512 bits" if provided and that it MUST be used in static-static mode is a rule of the protocol
//! and is **not enforced** here: any length is accepted, and a policy or the caller decides) and NIST SP 800-135 Rev. 1
//! section 5.1, which names this KDF as approved in the context of an X9.42 scheme. RFC 2631 names SHA-1; the hash is any
//! [`Hash`] of the crate (OpenSSL's `X942KDF-ASN1` takes any digest). The **optional fields `partyBInfo [1]` and
//! `suppPrivInfo [3]`** of the full X9.42 structure are not in RFC 2631 and X9.42 is not served: their tags and layout (the
//! same explicit `OCTET STRING`, in tag order between `partyAInfo` and `suppPubInfo` and after it) are **taken from
//! OpenSSL's `X942KDF-ASN1`** and agree with it, and are marked so here and in `docs/sources.md`; so is a `suppPubInfo` left
//! out, which RFC 2631 does not allow. OpenSSL's default `use-keybits` takes the length of the *key-wrap algorithm's* key
//! for `suppPubInfo`, not of the output: this module has no table of algorithms, so `suppPubInfo` is always the caller's.
//!
//! The Concat variant of X9.42 that OpenSSL names `X942KDF-CONCAT` is, byte for byte, the X9.63 order `Hash (Z || counter
//! || info)` (`crate::x963kdf`), not the `counter || Z || info` of SP 800-56A (`crate::sp80056c::concat_kdf`); that
//! equality is measured against OpenSSL (`tests/x9kdf.rs`) and no served text states it.
//!
//! # FIPS mode
//!
//! As `crate::x963kdf`: an approved hash of this crate, `ZZ` of at least 112 bits and the module's own known-answer test
//! (`selftest::kdf_x942`, **no published vector**: computed with Python's `hashlib` from RFC 2631's definition and agreed by
//! OpenSSL). SP 800-135 Rev. 1 section 5.1 asks that it run inside an ANS X9.42 key agreement, which the module cannot see.

use crate::error::Error;
use crate::hash::Hash;
use crate::x9der::{check_oid_content, len_octets, push_explicit_octets, push_tlv};
use alloc::vec::Vec;

/// The `OtherInfo` of RFC 2631 section 2.1.2, without its counter: [`OtherInfo::der`] makes the DER of one block.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct OtherInfo<'a> {
    algorithm: &'a [u8],
    party_a_info: Option<&'a [u8]>,
    party_b_info: Option<&'a [u8]>,
    supp_pub_info: Option<&'a [u8]>,
    supp_priv_info: Option<&'a [u8]>,
}

impl core::fmt::Debug for OtherInfo<'_> {
    /// The lengths of the fields only: `suppPrivInfo` is private by name.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let len = |o: Option<&[u8]>| o.map(<[u8]>::len);
        f.debug_struct("OtherInfo")
            .field("algorithm_len", &self.algorithm.len())
            .field("party_a_info_len", &len(self.party_a_info))
            .field("party_b_info_len", &len(self.party_b_info))
            .field("supp_pub_info_len", &len(self.supp_pub_info))
            .field("supp_priv_info_len", &len(self.supp_priv_info))
            .finish()
    }
}

impl<'a> OtherInfo<'a> {
    /// A structure for the key-wrap algorithm whose object identifier has the value octets `algorithm_oid` (the contents of
    /// the DER `OBJECT IDENTIFIER`, without its tag and length: `60 86 48 01 65 03 04 01 05` for `id-aes128-wrap`, RFC 3565
    /// section 2.3.2), and no other field.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when `algorithm_oid` cannot be the value of an object identifier (empty, ends inside a
    /// subidentifier, or has a padded subidentifier).
    pub fn new(algorithm_oid: &'a [u8]) -> Result<Self, Error> {
        check_oid_content(algorithm_oid)?;
        Ok(Self {
            algorithm: algorithm_oid,
            party_a_info: None,
            party_b_info: None,
            supp_pub_info: None,
            supp_priv_info: None,
        })
    }

    /// Sets `partyAInfo [0]`, the sender's `ukm` (RFC 2631: 512 bits when present; not enforced).
    #[must_use]
    pub const fn party_a_info(mut self, octets: &'a [u8]) -> Self {
        self.party_a_info = Some(octets);
        self
    }

    /// Sets `partyBInfo [1]` (X9.42; layout from the OpenSSL oracle only, see the module documentation).
    #[must_use]
    pub const fn party_b_info(mut self, octets: &'a [u8]) -> Self {
        self.party_b_info = Some(octets);
        self
    }

    /// Sets `suppPubInfo [2]`: for RFC 2631, [`key_bits`] of the length of the key to derive.
    #[must_use]
    pub const fn supp_pub_info(mut self, octets: &'a [u8]) -> Self {
        self.supp_pub_info = Some(octets);
        self
    }

    /// Sets `suppPrivInfo [3]` (X9.42; layout from the OpenSSL oracle only, see the module documentation).
    #[must_use]
    pub const fn supp_priv_info(mut self, octets: &'a [u8]) -> Self {
        self.supp_priv_info = Some(octets);
        self
    }

    /// The DER encoding of this `OtherInfo` with `counter` in `keyInfo`.
    #[must_use]
    pub fn der(&self, counter: u32) -> Vec<u8> {
        let mut key_info = Vec::with_capacity(self.algorithm.len() + 16);
        push_tlv(&mut key_info, 0x06, self.algorithm);
        push_tlv(&mut key_info, 0x04, &counter.to_be_bytes());
        // the body carries `suppPrivInfo`, so it is a guard allocated at its final size (growth would leave the earlier
        // allocation unwiped)
        let tlv = |n: usize| 1 + len_octets(n) + n;
        let explicit = |n: usize| 1 + len_octets(tlv(n)) + tlv(n);
        let fields = [
            self.party_a_info,
            self.party_b_info,
            self.supp_pub_info,
            self.supp_priv_info,
        ];
        let capacity = tlv(key_info.len())
            + fields
                .iter()
                .flatten()
                .map(|octets| explicit(octets.len()))
                .sum::<usize>();
        let mut body = crate::ct::Secret::new(Vec::with_capacity(capacity));
        push_tlv(&mut body, 0x30, &key_info);
        for (n, field) in [
            (0, self.party_a_info),
            (1, self.party_b_info),
            (2, self.supp_pub_info),
            (3, self.supp_priv_info),
        ] {
            if let Some(octets) = field {
                push_explicit_octets(&mut body, n, octets);
            }
        }
        debug_assert_eq!(body.len(), capacity, "the body is built at its final size");
        let mut out = Vec::with_capacity(body.len() + 1 + len_octets(body.len()));
        push_tlv(&mut out, 0x30, &body);
        out
    }
}

/// The `suppPubInfo` of RFC 2631 section 2.1.2 for a key of `key_len` octets: its length in bits, 32 bits, network order.
///
/// # Errors
///
/// [`Error::TooLong`] when the bit count does not fit 32 bits.
pub fn key_bits(key_len: usize) -> Result<[u8; 4], Error> {
    u32::try_from(key_len)
        .ok()
        .and_then(|n| n.checked_mul(8))
        .map(u32::to_be_bytes)
        .ok_or(Error::TooLong("X9.42 key length in bits"))
}

/// In the FIPS mode: an approved hash of this crate, `ZZ` of at least 112 bits and the self-tests.
#[allow(
    clippy::unnecessary_wraps,
    unused_variables,
    clippy::extra_unused_type_parameters,
    reason = "without the `fips-mode` feature there is nothing to refuse"
)]
fn gate<H: Hash>(zz: &[u8]) -> Result<(), Error> {
    #[cfg(feature = "fips-mode")]
    {
        crate::fips::restrict(
            H::MODULE_HASH.is_some(),
            "FIPS mode: the X9.42 KDF needs an approved hash of this crate",
        )?;
        crate::fips::restrict(
            zz.len() >= 14,
            "FIPS mode: the shared secret ZZ of the X9.42 KDF is at least 112 bits",
        )?;
        crate::fips::require(H::MODULE_HASH.map_or(&[], |hash| hash.0))?;
        crate::fips::require(crate::fips::needs::KDF_X942)?;
    }
    Ok(())
}

/// Fills `out` with the ASN.1 KDF of X9.42 over `zz` and `info`: `Hash (ZZ || DER (OtherInfo (i)))` for `i` = 1, 2, ...
/// concatenated, the leftmost `out.len ()` octets. `zz` is the whole shared secret, **leading zeros kept** (RFC 2631: "ZZ
/// occupies as many octets as p").
///
/// # Errors
///
/// [`Error::Invalid`] for an empty `out`; [`Error::TooLong`] over `2^32 - 1` blocks; [`Error::Fips`] in the FIPS mode.
pub fn derive_asn1<H: Hash>(zz: &[u8], info: &OtherInfo<'_>, out: &mut [u8]) -> Result<(), Error> {
    gate::<H>(zz)?;
    derive_asn1_unchecked::<H>(zz, info, out)
}

/// [`derive_asn1`] without the gate of the FIPS mode: for that mode's own self-test.
pub(crate) fn derive_asn1_unchecked<H: Hash>(
    zz: &[u8],
    info: &OtherInfo<'_>,
    out: &mut [u8],
) -> Result<(), Error> {
    if out.is_empty() {
        return Err(Error::Invalid("X9.42 derives at least one octet"));
    }
    if (out.len().div_ceil(H::OUTPUT_LEN) as u64) > u64::from(u32::MAX) {
        return Err(Error::TooLong("X9.42 output over 2^32 - 1 blocks"));
    }
    for (counter, chunk) in (1u32..).zip(out.chunks_mut(H::OUTPUT_LEN)) {
        // `suppPrivInfo` may be private: the encoding is wiped after each block
        let der = crate::ct::Secret::new(info.der(counter));
        let mut h = H::new();
        h.update(zz);
        h.update(&der);
        let d = h.finalize_reset();
        chunk.copy_from_slice(&d.as_bytes()[..chunk.len()]);
    }
    Ok(())
}

/// [`derive_asn1`] after the rules of `policy`: [`crate::policy::Alg::X942Kdf`] allowed, `H` in `mac_hashes`, and the
/// output at least `kdf_min_output_len` and at most `kdf_max_output_len` octets.
///
/// # Errors
///
/// [`Error::Policy`] for a refusal; otherwise as [`derive_asn1`].
pub fn derive_asn1_under_policy<H: Hash>(
    zz: &[u8],
    info: &OtherInfo<'_>,
    out: &mut [u8],
    policy: &crate::policy::Policy,
) -> Result<(), Error> {
    policy.check_mac_hash_type::<H>()?;
    policy.check_kdf(
        crate::policy::Alg::X942Kdf,
        policy.kdf_min_salt_len,
        policy.kdf_min_iterations,
        out.len(),
    )?;
    derive_asn1::<H>(zz, info, out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `suppPrivInfo` is private by name: the `SEQUENCE` body that carries a copy of it while the DER is built is a guard
    /// that is wiped, and it is the only guard `der` makes (the returned encoding is the caller's). Review round 13.
    #[test]
    fn the_der_body_that_holds_supp_priv_info_is_wiped() {
        let oid = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x05];
        let info = OtherInfo::new(&oid)
            .unwrap()
            .party_a_info(&[1; 64])
            .supp_pub_info(&[0, 0, 1, 0x40])
            .supp_priv_info(&[0xa5; 200]);
        let before = crate::ct::observe::nonzero_drops();
        let der = info.der(1);
        assert_eq!(crate::ct::observe::nonzero_drops() - before, 1);
        // the guard is only the wipe: the encoding is unchanged by it
        assert_eq!(der[0], 0x30);
        assert!(der.windows(200).any(|w| w == [0xa5; 200]));
    }
}
