//! The seam: what the caller supplies because sbkit computes no hash, no PKCS #7 and no X.509 chain (ROADMAP.md rows
//! `sb.seam.traits`, `sb.seam.no-verify`, `sb.tbs-hash`; owner decision D1, default "the trait").
//!
//! Nothing here is implemented by the library. A caller implements [`Hasher`] and [`Pkcs7Verifier`] over whatever
//! cryptography it has; tests in `tests/seam.rs` use a fake. The shape follows `certpath`'s `SignatureVerifier`
//! (a trait the caller implements, with a distinct `Unsupported` answer). One deliberate difference from UEFI's
//! `EFI_PKCS7_VERIFY_PROTOCOL` (37.4, as recorded in `docs/sources.md`): that protocol matches against `db` and `dbx`
//! itself, whereas here the verifier returns the chain it used and sbkit does the matching.
//!
//! Status words: UEFI's `EFI_UNSUPPORTED`, `EFI_COMPROMISED_DATA` and `EFI_ABORTED` are never reused. "The verifier
//! lacks the capability" is [`VerifyError::Unsupported`] and "the hasher lacks the algorithm" is
//! [`HashError::Unsupported`]; both are distinct from a failure of the data.

use crate::hash::HashAlg;
use alloc::vec::Vec;

/// Why a [`Hasher`] gave no digest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum HashError {
    /// The hasher does not implement this algorithm. Not a failure of the data.
    Unsupported(HashAlg),
    /// The hasher implements the algorithm but failed (for example an allocation or backend error).
    Failed,
    /// The hasher returned a digest whose length is not the algorithm's ([`HashAlg::len`]). sbkit never passes such a
    /// digest on.
    BadLength {
        /// The algorithm asked for.
        alg: HashAlg,
        /// The length the hasher returned.
        got: usize,
    },
}

/// The caller's hash function. sbkit contains no hash code.
///
/// An implementation must answer every [`HashAlg`] that can occur in `dbx` (SHA-1, SHA-224, SHA-256, SHA-384 and
/// SHA-512 here): `docs/sources.md` records that 37.4 warns a revocation by another algorithm is otherwise missed. An
/// algorithm it cannot do is [`HashError::Unsupported`], never a made-up digest.
///
/// The trait is object-safe.
pub trait Hasher {
    /// The digest of the concatenation of `parts`, in order, as `alg` defines it. The result has exactly
    /// [`HashAlg::len`] bytes. Splitting the same bytes into different parts must not change the result (the parts
    /// exist so a caller can hash non-contiguous ranges of an image without copying).
    ///
    /// # Errors
    ///
    /// [`HashError::Unsupported`] when `alg` is not implemented, [`HashError::Failed`] on a backend failure.
    fn digest(&self, alg: HashAlg, parts: &[&[u8]]) -> Result<Vec<u8>, HashError>;
}

/// The hash of a certificate's `tbsCertificate` (row `sb.tbs-hash`; the `To-Be-Signed` hash of an `EFI_CERT_X509_SHA*`
/// entry, UEFI 2.11 32.5.3.3 B and C as the roadmap anchors it).
///
/// `tbs` must be the `tbsCertificate` encoding exactly as signed, supplied by the caller (for example from
/// `x509kit`'s `tbs_certificate`). sbkit does not parse DER, re-encode or trim it: the hasher sees these bytes and
/// no others.
///
/// # Errors
///
/// The hasher's own error, or [`HashError::BadLength`] when it returned a digest whose length is not `alg.len()`.
pub fn tbs_hash(hasher: &dyn Hasher, alg: HashAlg, tbs: &[u8]) -> Result<Vec<u8>, HashError> {
    let digest = hasher.digest(alg, &[tbs])?;
    if digest.len() != alg.len() {
        return Err(HashError::BadLength {
            alg,
            got: digest.len(),
        });
    }
    Ok(digest)
}

/// What a [`Pkcs7Verifier`] is asked to verify.
#[derive(Clone, Copy, Debug)]
pub struct VerifyRequest<'a> {
    /// The signature as found in the image: the DER `SignedData` (Authenticode or detached), uninterpreted by sbkit.
    pub signature: &'a [u8],
    /// The image digest the signature must cover.
    pub digest: &'a [u8],
    /// The algorithm that produced [`VerifyRequest::digest`].
    pub alg: HashAlg,
    /// The `db` certificates, as anchors the verifier may build towards. They are hints: a verifier returns the chain
    /// it found **even when it ends outside this set**, because sbkit does the matching itself, and `dbx` revocation
    /// must be checked on signatures that `db` does not authorise too.
    pub trust: &'a [&'a [u8]],
    /// The `dbx` certificates, as material for building paths and **never as anchors**: nothing is trusted for being
    /// here. A verifier must use them to complete the signer's chain and the timestamp authority's chain, so that an
    /// issuer left out of the `SignedData` but listed in `dbx` is still found (32.5.3.3 C), and report it in the chain it
    /// returns. `EFI_CERT_X509_SHA*` entries are only hashes and cannot be supplied this way: an issuer that is neither
    /// embedded nor listed as a certificate stays unseen. A verifier that enumerates every path may do much work over a
    /// large `dbx`; sbkit bounds only what it is handed back ([`crate::evaluate::MAX_CHAIN`]).
    pub candidates: &'a [&'a [u8]],
    /// The `dbt` certificates: anchors for the **timestamp authority's** chain only, as `trust` is for the signer's.
    /// They are not to be used to build the signer's chain, which they must never help to reach `db`.
    pub timestamp_trust: &'a [&'a [u8]],
}

/// A verified timestamp, as the verifier reports it. sbkit does not verify RFC 3161 tokens; this is evidence a
/// verifier asserts it has verified. The time is carried as calendar fields (UTC assumed by the verifier) rather than
/// an epoch value, so no clock or epoch convention is imposed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TimestampEvidence {
    /// Year.
    pub year: u16,
    /// Month, 1 to 12.
    pub month: u8,
    /// Day of month, 1 to 31.
    pub day: u8,
    /// Hour, 0 to 23.
    pub hour: u8,
    /// Minute, 0 to 59.
    pub minute: u8,
    /// Second, 0 to 60.
    pub second: u8,
    /// The certificates of the timestamp authority, DER, the signing certificate first, then **every** certificate above
    /// it on any path (the same completeness as [`SignerResult::chain`]). `dbx` is asked about all of them, so a
    /// revoked issuer cancels the timestamp. Empty when the verifier cannot report them: such a timestamp rescues
    /// nothing.
    pub tsa_chain: Vec<Vec<u8>>,
}

/// What a verifier found when verification succeeded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignerResult {
    /// The signer certificate, DER.
    pub signer_cert_der: Vec<u8>,
    /// **Every** certificate on every path from the signer that can be built from the `SignedData`, the anchors and
    /// [`VerifyRequest::candidates`], DER,
    /// the signer certificate first. It must not stop at a trust anchor, and a second (cross-signed) path belongs in it
    /// too: `dbx` forbids "any certificate in the signing chain" (32.5.3.3 B and C), and a certificate left out here is
    /// never checked. sbkit cannot detect an incomplete chain. sbkit matches these against `db` and `dbx`; it does not build or
    /// check the chain.
    pub chain: Vec<Vec<u8>>,
    /// A timestamp the verifier verified, if the signature carried one.
    pub verified_timestamp: Option<TimestampEvidence>,
    /// The digest algorithm the signature itself named, when the verifier read it (it may differ from the algorithm
    /// the caller asked about; `docs/sources.md` notes the algorithm appears in several places that must agree).
    pub signed_alg: Option<HashAlg>,
}

/// A capability the verifier lacks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Capability {
    /// The digest algorithm of the request.
    DigestAlgorithm(HashAlg),
    /// The signature or public-key algorithm in the signature.
    SignatureAlgorithm,
    /// The container form (for example an Authenticode or `SignedData` variant the verifier does not read).
    ContainerForm,
    /// Timestamp (countersignature or RFC 3161) handling.
    Timestamp,
    /// Anything else, named by the implementation.
    Other(&'static str),
}

/// Why verification did not produce a [`SignerResult`] because of the data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Failure {
    /// The signature blob is not well formed.
    Malformed,
    /// The signed digest differs from the digest of the request.
    DigestMismatch,
    /// The signature value does not verify under the signer's key.
    BadSignature,
    /// No chain to the supplied trust set could be built.
    NoChain,
}

/// The two ways a [`Pkcs7Verifier`] declines to return a [`SignerResult`]. They are different answers: only
/// [`VerifyError::Failed`] says the data is bad.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum VerifyError {
    /// The verifier lacks a capability; nothing is known about the data. Never UEFI's `EFI_UNSUPPORTED`.
    Unsupported(Capability),
    /// The verifier did its work and the data failed.
    Failed(Failure),
}

/// The caller's PKCS #7 verification. sbkit implements no PKCS #7 and no X.509.
///
/// The trait is object-safe.
pub trait Pkcs7Verifier {
    /// Verify `request.signature` against the image digest and return the signer, the chain used and any verified
    /// timestamp.
    ///
    /// # Errors
    ///
    /// [`VerifyError::Unsupported`] when the verifier lacks a capability, [`VerifyError::Failed`] when the data fails.
    fn verify(&self, request: &VerifyRequest<'_>) -> Result<SignerResult, VerifyError>;
}

/// Returned when a certificate-dependent question is asked and no verifier was supplied (row `sb.seam.no-verify`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NeedsVerifier;

/// Unwrap the verifier or say one is needed. A caller of sbkit that has no verifier gets [`NeedsVerifier`] for every
/// question that depends on a certificate; it never gets an "allowed".
///
/// # Errors
///
/// [`NeedsVerifier`] when `verifier` is `None`.
pub fn require_verifier(
    verifier: Option<&dyn Pkcs7Verifier>,
) -> Result<&dyn Pkcs7Verifier, NeedsVerifier> {
    verifier.ok_or(NeedsVerifier)
}

/// The result of asking a certificate-dependent question. There is deliberately no variant that means "allowed":
/// this type says only whether there is a signer to reason about.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Outcome {
    /// No verifier was supplied.
    NeedsVerifier,
    /// The verifier lacks a capability.
    Unsupported(Capability),
    /// The verifier says the data fails.
    Failed(Failure),
    /// The verifier returned a signer and chain, still to be matched against `db` and `dbx` by the caller of this type.
    Verified(SignerResult),
}

/// Run `request` through the verifier if there is one.
#[must_use]
pub fn verify_with(verifier: Option<&dyn Pkcs7Verifier>, request: &VerifyRequest<'_>) -> Outcome {
    match require_verifier(verifier) {
        Err(NeedsVerifier) => Outcome::NeedsVerifier,
        Ok(v) => match v.verify(request) {
            Ok(r) => Outcome::Verified(r),
            Err(VerifyError::Unsupported(c)) => Outcome::Unsupported(c),
            Err(VerifyError::Failed(f)) => Outcome::Failed(f),
        },
    }
}

/// The parts of a certificate sbkit needs and cannot read itself (it parses no DER), for the `dbx` certificate rules
/// (UEFI 2.11 32.5.3.3 B and C).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertificateParts {
    /// The issuer name, DER, as encoded.
    pub issuer: Vec<u8>,
    /// The serial number's content octets.
    pub serial: Vec<u8>,
    /// The `tbsCertificate` encoding exactly as signed.
    pub tbs: Vec<u8>,
}

/// The caller's certificate reader (for example over `x509kit`). Object-safe.
pub trait CertificateReader {
    /// The parts of one DER certificate, or `None` when it cannot be read.
    fn parts(&self, der: &[u8]) -> Option<CertificateParts>;
}
