//! The signature step of RFC 5280 6.1.3 (a) (1) and the key handoff of 6.1.4 (d) to (f) and 6.1.5 (c) to (e).
//!
//! certpath carries no cryptography. The caller's [`SignatureVerifier`] is handed the working key, the signature
//! algorithm identifier, the exact `tbsCertificate` octets and the signature, and answers [`Verdict`]. An adapter
//! over `tlskit::sigverify` is in `extras/certpath-tlskit`, outside this crate's dependency graph.

use x509kit::{AlgorithmIdentifier, BitString, ObjectIdentifier, SubjectPublicKeyInfo};

/// RFC 9925 3.1: `id-alg-unsigned`, the signature algorithm of a certificate that is never validly signed.
pub const ID_ALG_UNSIGNED: &[u64] = &[1, 3, 6, 1, 5, 5, 7, 6, 36];

/// The three answers a verifier gives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Verdict {
    /// The signature verifies under the key with that algorithm.
    Accepted,
    /// The signature does not verify.
    Rejected,
    /// The verifier does not implement the algorithm or the key type. Fails the path, distinctly from `Rejected`.
    Unsupported,
}

/// `working_public_key_algorithm`, `working_public_key` and `working_public_key_parameters` (RFC 5280 6.1.2 (g) to
/// (i)).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WorkingKey<'a> {
    /// The `subjectPublicKeyInfo` the key was taken from, for x509kit's typed accessors (`rsa_public_key`,
    /// `ec_public_key`). Its own parameters may be absent where [`WorkingKey::parameters`] holds inherited ones.
    pub spki: SubjectPublicKeyInfo<'a>,
    /// The working public key algorithm.
    pub algorithm: ObjectIdentifier<'a>,
    /// The working public key parameters: the encoding of the parameters element, or `None` for null.
    pub parameters: Option<&'a [u8]>,
}

const DER_NULL: [u8; 2] = [0x05, 0x00];

fn non_null(parameters: Option<&[u8]>) -> Option<&[u8]> {
    parameters.filter(|p| *p != DER_NULL.as_slice())
}

impl<'a> WorkingKey<'a> {
    /// The key as the trust anchor or a certificate states it.
    #[must_use]
    pub fn from_spki(spki: SubjectPublicKeyInfo<'a>) -> Self {
        Self {
            spki,
            algorithm: spki.algorithm.oid,
            parameters: non_null(spki.algorithm.parameters),
        }
    }

    /// The `subjectPublicKey` bits.
    #[must_use]
    pub const fn public_key(&self) -> BitString<'a> {
        self.spki.public_key
    }

    /// RFC 5280 6.1.4 (d) to (f) and 6.1.5 (c) to (e): take the subject's key and algorithm; take its parameters when
    /// they are non-null; otherwise keep the old parameters when the algorithm is unchanged and set them to null
    /// when it differs.
    #[must_use]
    pub fn handoff(&self, subject: SubjectPublicKeyInfo<'a>) -> Self {
        let own = non_null(subject.algorithm.parameters);
        let parameters = match own {
            Some(p) => Some(p),
            None if subject.algorithm.oid == self.algorithm => self.parameters,
            None => None,
        };
        Self {
            spki: subject,
            algorithm: subject.algorithm.oid,
            parameters,
        }
    }
}

/// What a verifier is asked.
#[derive(Clone, Copy, Debug)]
pub struct SignatureRequest<'a> {
    /// The key the signature must verify under.
    pub key: &'a WorkingKey<'a>,
    /// The certificate's signature algorithm identifier (`signatureAlgorithm`, equal to the inner `signature`).
    pub signature_algorithm: AlgorithmIdentifier<'a>,
    /// The exact `tbsCertificate` encoding from the input.
    pub signed: &'a [u8],
    /// The `signatureValue` octets.
    pub signature: &'a [u8],
}

/// The caller's signature verification. Nothing in certpath hashes or does arithmetic.
pub trait SignatureVerifier {
    /// Verify one certificate signature.
    fn verify(&self, request: &SignatureRequest<'_>) -> Verdict;
}
