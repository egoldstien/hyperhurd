//! A [`certpath::SignatureVerifier`] over `tlskit::sigverify`.
//!
//! `sigverify` is shaped for TLS: it takes a `SignatureScheme` (a TLS code point) and the signer's key as RSA
//! modulus and exponent or an uncompressed SEC1 point. X.509 names an algorithm by object identifier, so this adapter
//! maps the identifiers `sigverify` can verify onto the matching scheme and refuses the rest as
//! [`Verdict::Unsupported`], which fails a path distinctly from a signature that does not verify.
//!
//! Mapped (RFC 4055 and RFC 5758 name the identifiers; the table below is the one x509kit's `oids` module holds):
//! `sha256WithRSAEncryption`, `sha384WithRSAEncryption`, `sha512WithRSAEncryption` to `rsa_pkcs1_sha256/384/512`;
//! `ecdsa-with-SHA256`, `ecdsa-with-SHA384` and `ecdsa-with-SHA512` to `ecdsa_secp256r1_sha256`, `ecdsa_secp384r1_sha384`
//! and `ecdsa_secp521r1_sha512` (P-521 is built in tlskit since 2026-12-05);
//! `sha1WithRSAEncryption` to `rsa_pkcs1_sha1` only when [`TlskitVerifier::allow_legacy`] is set. `id-ml-dsa-44`,
//! `id-ml-dsa-65` and `id-ml-dsa-87` (`2.16.840.1.101.3.4.3.17` to `19`, RFC 9881 section 2) to the schemes `mldsa44`,
//! `mldsa65` and `mldsa87` (`0x0904` to `0x0906`, `draft-ietf-tls-mldsa`, work in progress), with the key taken from
//! x509kit's `pq_public_key` (the raw FIPS 204 public key of RFC 9881 section 4); the signature is pure ML-DSA over the
//! DER `TBSCertificate` with the empty context (RFC 9881 section 3), which is what `sigverify` does for those schemes.
//! RSASSA-PSS (its parameters are not read here), Ed25519, Ed448, DSA, MD2, MD5, HashML-DSA (RFC 9881 section 8.3: not
//! to be used) and SLH-DSA, HSS and XMSS (tlskit has no verification for them) are unsupported.
//!
//! The verification runs with `ProtocolVersion::Tls12` rules, the permissive of the two (PKCS#1 v1.5 is allowed, and
//! an ECDSA signature may use any curve the key is on), except for ML-DSA, which `sigverify` accepts only under
//! `ProtocolVersion::Tls13` (the scheme exists only there; an X.509 signature does not depend on the TLS version). A
//! signature scheme the helper refuses (a weak hash, a curve mismatch, an ML-DSA key of another parameter set than the
//! identifier) is reported as `Unsupported`; a signature that does not verify, and a key that cannot be used (an
//! ML-DSA key of a wrong length included), as `Rejected`.

use certpath::{SignatureRequest, SignatureVerifier, Verdict};
use tlskit::auth::SignatureScheme;
use tlskit::error::{Alert, Error};
use tlskit::sigverify::{self, ProtocolVersion, PublicKeyMaterial};
use x509kit::algorithms_more::{ID_ML_DSA_44, ID_ML_DSA_65, ID_ML_DSA_87};
use x509kit::pq::PqAlgorithm;
use x509kit::{KeyKind, oids};

/// The adapter. `Default` is strict: no SHA-1.
#[derive(Clone, Copy, Debug, Default)]
pub struct TlskitVerifier {
    /// Accept `sha1WithRSAEncryption` (and the weak-hash ECDSA pairs `sigverify` gates the same way). Off by default.
    pub allow_legacy: bool,
}

/// The `SignatureScheme` for an X.509 signature algorithm identifier, if `sigverify` can verify it.
#[must_use]
pub fn scheme_of(
    oid: &x509kit::ObjectIdentifier<'_>,
    allow_legacy: bool,
) -> Option<SignatureScheme> {
    let is = |arcs: &[u64]| oids::is(oid, arcs);
    Some(if is(oids::SHA256_WITH_RSA_ENCRYPTION) {
        SignatureScheme::RSA_PKCS1_SHA256
    } else if is(oids::SHA384_WITH_RSA_ENCRYPTION) {
        SignatureScheme::RSA_PKCS1_SHA384
    } else if is(oids::SHA512_WITH_RSA_ENCRYPTION) {
        SignatureScheme::RSA_PKCS1_SHA512
    } else if is(oids::ECDSA_WITH_SHA256) {
        SignatureScheme::ECDSA_SECP256R1_SHA256
    } else if is(oids::ECDSA_WITH_SHA384) {
        SignatureScheme::ECDSA_SECP384R1_SHA384
    } else if is(oids::ECDSA_WITH_SHA512) {
        SignatureScheme::ECDSA_SECP521R1_SHA512
    } else if is(ID_ML_DSA_44) {
        sigverify::MLDSA44
    } else if is(ID_ML_DSA_65) {
        sigverify::MLDSA65
    } else if is(ID_ML_DSA_87) {
        sigverify::MLDSA87
    } else if allow_legacy && is(oids::SHA1_WITH_RSA_ENCRYPTION) {
        sigverify::RSA_PKCS1_SHA1
    } else {
        return None;
    })
}

/// Whether `scheme` is one of the three ML-DSA schemes.
fn is_ml_dsa(scheme: SignatureScheme) -> bool {
    [sigverify::MLDSA44, sigverify::MLDSA65, sigverify::MLDSA87].contains(&scheme)
}

impl SignatureVerifier for TlskitVerifier {
    fn verify(&self, request: &SignatureRequest<'_>) -> Verdict {
        let Some(scheme) = scheme_of(&request.signature_algorithm.oid, self.allow_legacy) else {
            return Verdict::Unsupported;
        };
        let spki = request.key.spki;
        let material = match spki.kind() {
            KeyKind::Rsa => match spki.rsa_public_key() {
                Ok(k) => PublicKeyMaterial::Rsa {
                    modulus: k.modulus_magnitude(),
                    exponent: k.exponent_magnitude(),
                },
                Err(_) => return Verdict::Rejected,
            },
            KeyKind::Ec { .. } => match spki.ec_public_key() {
                Ok(k) => PublicKeyMaterial::Ec(k.point),
                Err(_) => return Verdict::Rejected,
            },
            // ML-DSA keys are not classified by `kind`; x509kit's `pq_public_key` checks the length of the parameter set.
            _ => match PqAlgorithm::from_oid(&spki.algorithm.oid) {
                Some(PqAlgorithm::MlDsa(_)) => match spki.pq_public_key() {
                    Ok(k) => PublicKeyMaterial::MlDsa(k.bytes),
                    Err(_) => return Verdict::Rejected,
                },
                _ => return Verdict::Unsupported,
            },
        };
        let policy = sigverify::Policy {
            allow_legacy: self.allow_legacy,
            // The other fields (the RSA DigestInfo policy) keep tlskit's strict default.
            ..sigverify::Policy::default()
        };
        match sigverify::verify_with_policy(
            scheme,
            &material,
            request.signed,
            request.signature,
            if is_ml_dsa(scheme) {
                ProtocolVersion::Tls13
            } else {
                ProtocolVersion::Tls12
            },
            policy,
        ) {
            Ok(()) => Verdict::Accepted,
            Err(Error::Alert(Alert::DecryptError | Alert::BadCertificate)) => Verdict::Rejected,
            Err(_) => Verdict::Unsupported,
        }
    }
}

/// A [`certpath::ocsp::DigestProvider`] over `tlskit`'s SHA-1 and SHA-2: the digests an OCSP `CertID` and a `KeyHash`
/// need (RFC 6960 4.1.1; RFC 9919 3.2.1 names SHA-1 and SHA-256). SHA-512/224 and SHA-512/256, the SHAKEs, MD2 and
/// MD5 are not implemented and answer `None`.
#[derive(Clone, Copy, Debug, Default)]
pub struct TlskitDigests;

impl certpath::ocsp::DigestProvider for TlskitDigests {
    fn digest(
        &self,
        algorithm: &x509kit::HashAlgorithm<'_>,
        data: &[u8],
        out: &mut [u8; 64],
    ) -> Option<usize> {
        use x509kit::HashAlgorithm as H;
        let n = match algorithm {
            H::Sha1 => {
                out[..20].copy_from_slice(&tlskit::sha1::sha1(data));
                20
            }
            H::Sha224 => {
                out[..28].copy_from_slice(&tlskit::sha2::sha224(data));
                28
            }
            H::Sha256 => {
                out[..32].copy_from_slice(&tlskit::sha2::sha256(data));
                32
            }
            H::Sha384 => {
                out[..48].copy_from_slice(&tlskit::sha2::sha384(data));
                48
            }
            H::Sha512 => {
                out[..64].copy_from_slice(&tlskit::sha2::sha512(data));
                64
            }
            _ => return None,
        };
        Some(n)
    }
}
