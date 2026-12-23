//! An opt-in algorithm profile: which signature algorithms and public keys a path, a CRL and an OCSP response may use
//! ([`AlgorithmProfile`], [`Inputs::algorithm_profile`](crate::Inputs::algorithm_profile)).
//!
//! The default, [`AlgorithmProfile::Any`], asks nothing: RFC 5280 section 6 does not restrict algorithms and the
//! caller's verifier decides what it supports. The others are the National Security Agency's suites, as recorded in
//! `docs/notes/cnsa.md` from the advisory "Immediate Actions to Push Toward Post-Quantum" (PP-26-4956, December 2026,
//! Appendix Tables I and II, read through the owner's note `tlskit/docs/notes/cnsa2.md`) and from the certificate profile
//! `draft-jenkins-cnsa2-pkix-profile-08` (an Internet-Draft, **work in progress, not an RFC**):
//!
//! - [`AlgorithmProfile::Cnsa2`]: every certificate, CRL and OCSP signature is ML-DSA-87 (`id-ml-dsa-87`, parameters
//!   absent; draft §4, §6.1, §8, §9), every public key is an ML-DSA-87 key, or an ML-KEM-1024 key in the target
//!   certificate only (draft §4, §6.4; an ML-KEM key cannot sign), and the certificates meet the profile of the draft
//!   (x509kit's `cnsa2::lint_cnsa2`: every MUST finding refuses the path).
//! - [`AlgorithmProfile::Cnsa2FirmwareSigning`]: the same, and additionally the stateful hash-based signatures HSS/LMS,
//!   XMSS and XMSS^MT (NIST SP 800-208), which Table I of the advisory approves **for signing firmware and software
//!   only** and the TLS and PKIX profile does not contain. A separate allowance for a code signing path, never part of
//!   [`AlgorithmProfile::Cnsa2`]. The draft's certificate rules are not applied (the draft is a TLS and PKIX profile).
//! - [`AlgorithmProfile::Cnsa1`]: the classical fallback of Table II: ECDSA with P-384 and SHA-384, RSA of at least 3072
//!   bits with SHA-384 or SHA-512 (PKCS #1 v1.5 or PSS). Every post-quantum and every other classical algorithm is
//!   refused.
//!
//! Nothing here verifies a signature. The checks read the algorithm identifier and the key encoding only.

use x509kit::algorithms_more::{HashAlgorithm, KeyType, SignatureScheme};
use x509kit::{
    AlgorithmIdentifier, Curve, MlDsaLevel, MlKemLevel, PqAlgorithm, SubjectPublicKeyInfo,
};

/// Which algorithms a path, a CRL and an OCSP response may use.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum AlgorithmProfile {
    /// No restriction (the default).
    #[default]
    Any,
    /// CNSA 2.0 for TLS and PKIX: ML-DSA-87 signatures, ML-DSA-87 and ML-KEM-1024 keys, the certificate profile of
    /// `draft-jenkins-cnsa2-pkix-profile-08` (a draft).
    Cnsa2,
    /// [`AlgorithmProfile::Cnsa2`]'s algorithms plus HSS/LMS, XMSS and XMSS^MT, for a path that signs firmware or
    /// software (advisory Table I). The draft's certificate rules are not applied.
    Cnsa2FirmwareSigning,
    /// CNSA 1.0 (advisory Table II): ECDSA P-384 with SHA-384, RSA of 3072 bits or more with SHA-384 or SHA-512.
    Cnsa1,
}

/// What a profile refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The signature algorithm is not allowed (or its identifier is malformed for its algorithm).
    SignatureAlgorithm,
    /// The public key is not allowed: another algorithm, another parameter set or curve, too short, or malformed.
    PublicKey,
}

impl AlgorithmProfile {
    /// True for every profile but [`AlgorithmProfile::Any`].
    #[must_use]
    pub const fn is_restricted(self) -> bool {
        !matches!(self, Self::Any)
    }

    /// True for the two CNSA 2.0 profiles.
    #[must_use]
    pub const fn is_cnsa2(self) -> bool {
        matches!(self, Self::Cnsa2 | Self::Cnsa2FirmwareSigning)
    }

    /// Check a signature algorithm identifier.
    ///
    /// # Errors
    /// [`Refusal::SignatureAlgorithm`].
    pub fn check_signature(self, algorithm: &AlgorithmIdentifier<'_>) -> Result<(), Refusal> {
        if self == Self::Any {
            return Ok(());
        }
        let Ok(sig) = algorithm.signature_algorithm() else {
            return Err(Refusal::SignatureAlgorithm);
        };
        let ok = match (self, sig.scheme) {
            (Self::Any, _)
            | (Self::Cnsa2 | Self::Cnsa2FirmwareSigning, SignatureScheme::MlDsa(MlDsaLevel::L87))
            | (
                Self::Cnsa2FirmwareSigning,
                SignatureScheme::Hss | SignatureScheme::Xmss | SignatureScheme::XmssMt,
            ) => true,
            (Self::Cnsa1, SignatureScheme::Ecdsa { hash }) => hash == HashAlgorithm::Sha384,
            (Self::Cnsa1, SignatureScheme::RsaPkcs1 { hash }) => sha384_or_512(hash),
            (Self::Cnsa1, SignatureScheme::RsaPss(p)) => sha384_or_512(p.hash),
            _ => false,
        };
        if ok {
            Ok(())
        } else {
            Err(Refusal::SignatureAlgorithm)
        }
    }

    /// Check a public key. `may_encapsulate` is whether an ML-KEM-1024 key is acceptable here (the target
    /// certificate of a CNSA 2.0 path: an ML-KEM key never signs, so an issuer's key is never one).
    ///
    /// # Errors
    /// [`Refusal::PublicKey`].
    pub fn check_key(
        self,
        spki: &SubjectPublicKeyInfo<'_>,
        may_encapsulate: bool,
    ) -> Result<(), Refusal> {
        let ok = match self {
            Self::Any => true,
            Self::Cnsa2 | Self::Cnsa2FirmwareSigning => {
                matches!(
                    spki.pq_public_key().map(|k| k.algorithm),
                    Ok(PqAlgorithm::MlDsa(MlDsaLevel::L87))
                ) || (may_encapsulate
                    && matches!(
                        spki.pq_public_key().map(|k| k.algorithm),
                        Ok(PqAlgorithm::MlKem(MlKemLevel::L1024))
                    ))
                    || (self == Self::Cnsa2FirmwareSigning
                        && matches!(
                            spki.pq_public_key().map(|k| k.algorithm),
                            Ok(PqAlgorithm::Hss | PqAlgorithm::Xmss | PqAlgorithm::XmssMt)
                        ))
            }
            Self::Cnsa1 => match spki.key_type() {
                Some(KeyType::Rsa) => spki
                    .rsa_public_key()
                    .is_ok_and(|k| modulus_bits(k.modulus_magnitude()) >= 3072),
                Some(KeyType::RsaPss) => spki
                    .rsa_pss_public_key()
                    .is_ok_and(|k| modulus_bits(k.key.modulus_magnitude()) >= 3072),
                Some(KeyType::Ec { .. }) => spki
                    .ec_public_key()
                    .is_ok_and(|k| k.curve == Curve::Secp384r1),
                _ => false,
            },
        };
        if ok { Ok(()) } else { Err(Refusal::PublicKey) }
    }
}

fn sha384_or_512(hash: HashAlgorithm<'_>) -> bool {
    matches!(hash, HashAlgorithm::Sha384 | HashAlgorithm::Sha512)
}

/// The bit length of a big-endian magnitude without a pad octet.
fn modulus_bits(magnitude: &[u8]) -> usize {
    match magnitude.first() {
        Some(&top) => magnitude.len() * 8 - top.leading_zeros() as usize,
        None => 0,
    }
}
