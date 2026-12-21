//! The public key of a certificate in the shape [`tlskit::sigverify::PublicKeyMaterial`] takes, plus SHA-256
//! fingerprints for display and pinning.
//!
//! The code is [`tlskit::spki`], the core's, behind its `pki` feature, which this crate turns on. What stays here is
//! this crate's error type: the functions below are the core's with [`crate::Error`] in the place of
//! [`tlskit::spki::Error`].

use crate::error::Result;
use x509kit::SubjectPublicKeyInfo;

pub use tlskit::spki::{
    Curve, PssHash, PublicKey, colon_hex, fingerprint_sha256, hex_upper, pin_text,
};

/// [`tlskit::spki::spki_of_certificate`].
///
/// # Errors
///
/// [`crate::Error::Certificate`] if x509kit refuses the certificate.
pub fn spki_of_certificate(cert_der: &[u8]) -> Result<&[u8]> {
    Ok(tlskit::spki::spki_of_certificate(cert_der)?)
}

/// [`tlskit::spki::public_key`].
///
/// # Errors
///
/// [`crate::Error::Unsupported`] for another algorithm, curve or a compressed point; [`crate::Error::Invalid`] for a
/// malformed key; [`crate::Error::Der`] for an encoding berkit refuses.
pub fn public_key<'a>(spki: &SubjectPublicKeyInfo<'a>) -> Result<PublicKey<'a>> {
    Ok(tlskit::spki::public_key(spki)?)
}

/// [`tlskit::spki::public_key_of_spki_der`].
///
/// # Errors
///
/// [`crate::Error::Certificate`] if x509kit refuses the encoding, then as [`public_key`].
pub fn public_key_of_spki_der(spki_der: &[u8]) -> Result<PublicKey<'_>> {
    Ok(tlskit::spki::public_key_of_spki_der(spki_der)?)
}

/// [`tlskit::spki::public_key_of_certificate`].
///
/// # Errors
///
/// [`crate::Error::Certificate`] if x509kit refuses the certificate, then as [`public_key`].
pub fn public_key_of_certificate(cert_der: &[u8]) -> Result<PublicKey<'_>> {
    Ok(tlskit::spki::public_key_of_certificate(cert_der)?)
}

/// [`tlskit::spki::spki_fingerprint_of_certificate`].
///
/// # Errors
///
/// As [`spki_of_certificate`].
pub fn spki_fingerprint_of_certificate(cert_der: &[u8]) -> Result<[u8; 32]> {
    Ok(tlskit::spki::spki_fingerprint_of_certificate(cert_der)?)
}
