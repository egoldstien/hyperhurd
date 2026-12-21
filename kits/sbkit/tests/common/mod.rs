//! Fakes for the certificate rules. The hasher is NOT a cryptographic hash and the reader reads no DER.

#![allow(dead_code)] // each test binary uses part of this

use sbkit::hash::HashAlg;
use sbkit::seam::{CertificateParts, CertificateReader, HashError, Hasher};

/// Deterministic, order-dependent and different for each algorithm.
pub fn fake_hash(alg: HashAlg, data: &[u8]) -> Vec<u8> {
    let mut state = data.iter().fold(0xcbf2_9ce4_8422_2325u64, |h, b| {
        (h ^ u64::from(*b)).wrapping_mul(0x0100_0000_01b3)
    });
    (0..alg.len())
        .map(|_| {
            state = (state ^ alg.len() as u64).wrapping_mul(0x0100_0000_01b3);
            state.to_be_bytes()[0]
        })
        .collect()
}

pub struct FakeHasher;

impl Hasher for FakeHasher {
    fn digest(&self, alg: HashAlg, parts: &[&[u8]]) -> Result<Vec<u8>, HashError> {
        Ok(fake_hash(alg, &parts.concat()))
    }
}

/// A hasher with SHA-256 and nothing else.
pub struct Sha256Only;

impl Hasher for Sha256Only {
    fn digest(&self, alg: HashAlg, parts: &[&[u8]]) -> Result<Vec<u8>, HashError> {
        if alg != HashAlg::Sha256 {
            return Err(HashError::Unsupported(alg));
        }
        FakeHasher.digest(alg, parts)
    }
}

/// Reads the made-up certificate form `issuer:serial:tbs`, with an optional `|signature` suffix that is not part of
/// any field (so two encodings can name the same certificate); anything else is unreadable.
pub struct FakeReader;

impl CertificateReader for FakeReader {
    fn parts(&self, der: &[u8]) -> Option<CertificateParts> {
        let mut fields = der.splitn(3, |b| *b == b':');
        Some(CertificateParts {
            issuer: fields.next()?.to_vec(),
            serial: fields.next()?.to_vec(),
            tbs: fields.next()?.split(|b| *b == b'|').next()?.to_vec(),
        })
    }
}

pub mod eval;
pub mod verifier;
