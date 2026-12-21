//! Ready-made signers for the server test peers, so a peer can be built without hand-rolling a signature.
//!
//! [`crate::tls12_server::Signer`] signs the `ServerKeyExchange` content and [`crate::tls13_server::Signer`] the
//! `CertificateVerify` content; the crate holds no private-key parser and no random source, so the caller supplies the
//! key and, where a scheme needs it, the randomness. The types here implement those traits over this crate's own
//! primitives:
//!
//! | Type | Key | Schemes | TLS 1.2 | TLS 1.3 |
//! |---|---|---|---|---|
//! | [`RsaPssSigner`] | [`RsaPrivateKey`] | `rsa_pss_rsae_sha256`, `_sha384`, `_sha512` ([`RsaPssSigner::new`]); `rsa_pss_pss_sha256`, `_sha384`, `_sha512` for an `id-RSASSA-PSS` certificate key ([`RsaPssSigner::new_pss_pss`]) | yes | yes (the only RSA signatures a `CertificateVerify` may carry) |
//! | [`RsaPkcs1Signer`] | [`RsaPrivateKey`] | `rsa_pkcs1_sha256`, `_sha384`, `_sha512` | yes | no: refused by the TLS 1.3 server, so the type does not implement its trait |
//! | [`EcdsaSigner`] | P-256, P-384 or P-521 [`SecretKey`](crate::p256::SecretKey) | `ecdsa_secp256r1_sha256`, `ecdsa_secp384r1_sha384`, `ecdsa_secp521r1_sha512` | yes | yes |
//! | [`MlDsaSigner`] | [`MlDsaKey`] | `mldsa44`, `mldsa65` or `mldsa87`, the one of the key's parameter set (`draft-ietf-tls-mldsa-06`, work in progress) | no: the draft defines the schemes for TLS 1.3 only, so the type does not implement the TLS 1.2 trait | yes, and as a [`ClientSigner`] |
//!
//! # Randomness
//!
//! The PSS salt (as long as the digest, the length the verifier in [`crate::sigverify`] expects) is drawn from the
//! caller's [`Random`] at every signature; a failing source is an error and no signature is produced. ECDSA is
//! deterministic (RFC 6979, with the HMAC of [`crate::hmac`]) and PKCS#1 v1.5 has no randomness, so neither takes
//! a `Random`. ML-DSA signs hedged (FIPS 204 section 3.4, the default of the standard) with 32 octets from the caller's
//! [`Random`] per signature ([`MlDsaSigner::new`]), or deterministically ([`MlDsaSigner::deterministic`], which FIPS 204
//! section 3.4 warns lets the signing time depend on the message). No type here reads an operating-system source.
//!
//! # Why two traits, not one
//!
//! The two server traits differ in shape (`sign(scheme, content)` with a list of schemes and a key kind in TLS 1.2,
//! `sign(content)` with one scheme in TLS 1.3) and both are implemented by callers already, so a merged trait would
//! break them. The types here implement both; see `docs/notes/apigaps.md`.
//!
//! # Example
//!
//! An ECDSA P-256 signer used as a TLS 1.3 signer and checked with the helper an `Authenticator` would call.
//!
//! ```
//! use tlskit::auth::{ProtocolVersion, SignatureScheme};
//! use tlskit::sigverify::{self, PublicKeyMaterial};
//! use tlskit::signer::EcdsaSigner;
//! use tlskit::{p256, tls13_server::Signer};
//!
//! let key = p256::SecretKey::from_random_octets(&[0x42; 32]).unwrap();
//! let point = key.public_key().to_sec1_uncompressed();
//! let mut signer = EcdsaSigner::p256(key);
//! assert_eq!(signer.scheme(), SignatureScheme::ECDSA_SECP256R1_SHA256);
//!
//! let content = b"the CertificateVerify content";
//! let signature = signer.sign(content).unwrap();
//! sigverify::verify(
//!     signer.scheme(),
//!     &PublicKeyMaterial::Ec(&point),
//!     content,
//!     &signature,
//!     ProtocolVersion::Tls13,
//! )
//! .unwrap();
//! ```

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt;

use crate::auth::{ClientSigner, SignatureScheme};
use crate::ecdsa;
use crate::error::{Error, Result};
use crate::hash::Hash;
use crate::hmac::Hmac as HmacOf;
use crate::mldsa::{MlDsaKey, ParameterSet};
use crate::rsa::{HashAlg, RsaHasher, RsaPrivateKey};
use crate::sha2::{Sha256, Sha384, Sha512};
use crate::sigverify::Hasher;
use crate::tls::Random;
use crate::tls12_server::{Signer as Signer12, SignerKind};
use crate::tls13_server::Signer as Signer13;
use crate::{p256, p384, p521};

const RSA_PSS_RSAE: [SignatureScheme; 3] = [
    SignatureScheme::RSA_PSS_RSAE_SHA256,
    SignatureScheme::RSA_PSS_RSAE_SHA384,
    SignatureScheme::RSA_PSS_RSAE_SHA512,
];
const RSA_PSS_PSS: [SignatureScheme; 3] = [
    crate::sigverify::RSA_PSS_PSS_SHA256,
    crate::sigverify::RSA_PSS_PSS_SHA384,
    crate::sigverify::RSA_PSS_PSS_SHA512,
];
const RSA_PKCS1: [SignatureScheme; 3] = [
    SignatureScheme::RSA_PKCS1_SHA256,
    SignatureScheme::RSA_PKCS1_SHA384,
    SignatureScheme::RSA_PKCS1_SHA512,
];

/// The hash of an `rsa_pss_rsae_*` or `rsa_pss_pss_*` scheme: the arithmetic is the same, the difference is the OID of
/// the certificate key (RFC 9846 section 4.3.3).
fn pss_hash(scheme: SignatureScheme) -> Option<HashAlg> {
    use crate::sigverify::{RSA_PSS_PSS_SHA256, RSA_PSS_PSS_SHA384, RSA_PSS_PSS_SHA512};
    match scheme {
        SignatureScheme::RSA_PSS_RSAE_SHA256 | RSA_PSS_PSS_SHA256 => Some(HashAlg::Sha256),
        SignatureScheme::RSA_PSS_RSAE_SHA384 | RSA_PSS_PSS_SHA384 => Some(HashAlg::Sha384),
        SignatureScheme::RSA_PSS_RSAE_SHA512 | RSA_PSS_PSS_SHA512 => Some(HashAlg::Sha512),
        _ => None,
    }
}

/// The hash of an `rsa_pkcs1_sha*` scheme (SHA-2 only: a signer never produces SHA-1).
fn pkcs1_hash(scheme: SignatureScheme) -> Option<HashAlg> {
    match scheme {
        SignatureScheme::RSA_PKCS1_SHA256 => Some(HashAlg::Sha256),
        SignatureScheme::RSA_PKCS1_SHA384 => Some(HashAlg::Sha384),
        SignatureScheme::RSA_PKCS1_SHA512 => Some(HashAlg::Sha512),
        _ => None,
    }
}

fn digest_of(alg: HashAlg, content: &[u8]) -> Vec<u8> {
    Hasher.digest(alg, &[content])
}

fn pick(schemes: &[SignatureScheme], allowed: &[SignatureScheme]) -> Result<Vec<SignatureScheme>> {
    if schemes.is_empty() || schemes.iter().any(|s| !allowed.contains(s)) {
        return Err(Error::Unsupported("signature scheme for this signer"));
    }
    Ok(schemes.to_vec())
}

// ---- RSASSA-PSS ---------------------------------------------------------------------------------------------------

/// RSASSA-PSS with `rsa_pss_rsae_*` schemes over an [`RsaPrivateKey`]; the salt comes from the caller's [`Random`].
///
/// Implements [`crate::tls12_server::Signer`] (kind [`SignerKind::Rsa`], every configured scheme offered) and
/// [`crate::tls13_server::Signer`] (the first configured scheme, `rsa_pss_rsae_sha256` by default). The key must belong to
/// the first certificate of the chain the server sends; the crate cannot check that. A modulus too short for the
/// scheme's salt (SHA-512 needs 130 octets, so a 2048-bit key is fine) is an error at signing time.
pub struct RsaPssSigner {
    key: RsaPrivateKey,
    rng: Box<dyn Random + Send>,
    schemes: Vec<SignatureScheme>,
    /// The certificate key is `id-RSASSA-PSS`: the schemes are `rsa_pss_pss_*`.
    pss_oid: bool,
}

impl fmt::Debug for RsaPssSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "RsaPssSigner({} schemes, key redacted)",
            self.schemes.len()
        )
    }
}

impl RsaPssSigner {
    /// A signer for the three `rsa_pss_rsae_*` schemes, `rsa_pss_rsae_sha256` first.
    #[must_use]
    pub fn new(key: RsaPrivateKey, rng: Box<dyn Random + Send>) -> Self {
        Self {
            key,
            rng,
            schemes: RSA_PSS_RSAE.to_vec(),
            pss_oid: false,
        }
    }

    /// A signer for a certificate whose key carries the `id-RSASSA-PSS` OID: the three `rsa_pss_pss_*` schemes
    /// (RFC 9846 section 4.3.3), `rsa_pss_pss_sha256` first. The signature is the same RSASSA-PSS as the `rsae`
    /// schemes make; only the scheme code point, and so what the peer expects of the certificate, differs. A key
    /// restricted to one hash by its parameters wants [`Self::with_schemes`] with that hash's scheme.
    #[must_use]
    pub fn new_pss_pss(key: RsaPrivateKey, rng: Box<dyn Random + Send>) -> Self {
        Self {
            key,
            rng,
            schemes: RSA_PSS_PSS.to_vec(),
            pss_oid: true,
        }
    }

    /// Restricts and orders the schemes (most preferred first). TLS 1.3 uses the first.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] for an empty list or a scheme that is not one of the signer's family:
    /// `rsa_pss_rsae_sha256`, `_sha384` or `_sha512` from [`Self::new`], `rsa_pss_pss_sha256`, `_sha384` or
    /// `_sha512` from [`Self::new_pss_pss`].
    pub fn with_schemes(mut self, schemes: &[SignatureScheme]) -> Result<Self> {
        let allowed = if self.pss_oid {
            &RSA_PSS_PSS
        } else {
            &RSA_PSS_RSAE
        };
        self.schemes = pick(schemes, allowed)?;
        Ok(self)
    }

    /// Signs `content` with `scheme`: the scheme's hash for the message and for MGF1, a salt as long as the digest.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] for a scheme that was not configured, [`Error::Invalid`] when the random source fails
    /// or the modulus is too short.
    pub fn sign_with(&mut self, scheme: SignatureScheme, content: &[u8]) -> Result<Vec<u8>> {
        let alg = match pss_hash(scheme) {
            Some(a) if self.schemes.contains(&scheme) => a,
            _ => return Err(Error::Unsupported("signature scheme for this signer")),
        };
        let mut salt = alloc::vec![0u8; alg.digest_len()];
        if self.rng.fill(&mut salt).is_err() {
            crate::ct::zeroize(&mut salt);
            return Err(Error::Invalid("random source failed"));
        }
        let digest = digest_of(alg, content);
        let out = self.key.sign_pss(&Hasher, alg, alg, &digest, &salt);
        crate::ct::zeroize(&mut salt);
        Ok(out?)
    }
}

impl Signer12 for RsaPssSigner {
    fn kind(&self) -> SignerKind {
        SignerKind::Rsa
    }
    fn schemes(&self) -> &[SignatureScheme] {
        &self.schemes
    }
    fn sign(&mut self, scheme: SignatureScheme, content: &[u8]) -> Result<Vec<u8>> {
        self.sign_with(scheme, content)
    }
}

impl Signer13 for RsaPssSigner {
    fn scheme(&self) -> SignatureScheme {
        self.schemes[0]
    }
    fn sign(&mut self, content: &[u8]) -> Result<Vec<u8>> {
        let scheme = self.schemes[0];
        self.sign_with(scheme, content)
    }
}

// ---- RSASSA-PKCS1-v1_5 --------------------------------------------------------------------------------------------

/// RSASSA-PKCS1-v1_5 with `rsa_pkcs1_sha256`, `_sha384` and `_sha512` over an [`RsaPrivateKey`], for TLS 1.2 only.
///
/// Implements [`crate::tls12_server::Signer`] with kind [`SignerKind::Rsa`]. A TLS 1.3 `CertificateVerify` may not carry a
/// PKCS#1 v1.5 signature (RFC 9846 section 4.3.3), so the type has no [`crate::tls13_server::Signer`]. The signature is
/// deterministic: no randomness is needed.
pub struct RsaPkcs1Signer {
    key: RsaPrivateKey,
    schemes: Vec<SignatureScheme>,
}

impl fmt::Debug for RsaPkcs1Signer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "RsaPkcs1Signer({} schemes, key redacted)",
            self.schemes.len()
        )
    }
}

impl RsaPkcs1Signer {
    /// A signer for the three `rsa_pkcs1_sha*` schemes, SHA-256 first.
    #[must_use]
    pub fn new(key: RsaPrivateKey) -> Self {
        Self {
            key,
            schemes: RSA_PKCS1.to_vec(),
        }
    }

    /// Restricts and orders the schemes (most preferred first).
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] for an empty list or a scheme that is not `rsa_pkcs1_sha256`, `_sha384` or `_sha512`.
    pub fn with_schemes(mut self, schemes: &[SignatureScheme]) -> Result<Self> {
        self.schemes = pick(schemes, &RSA_PKCS1)?;
        Ok(self)
    }

    /// Signs `content` with `scheme`.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] for a scheme that was not configured, [`Error::Invalid`] for a modulus too short.
    pub fn sign_with(&mut self, scheme: SignatureScheme, content: &[u8]) -> Result<Vec<u8>> {
        match pkcs1_hash(scheme) {
            Some(alg) if self.schemes.contains(&scheme) => {
                Ok(self.key.sign_pkcs1_v15(alg, &digest_of(alg, content))?)
            }
            _ => Err(Error::Unsupported("signature scheme for this signer")),
        }
    }
}

impl Signer12 for RsaPkcs1Signer {
    fn kind(&self) -> SignerKind {
        SignerKind::Rsa
    }
    fn schemes(&self) -> &[SignatureScheme] {
        &self.schemes
    }
    fn sign(&mut self, scheme: SignatureScheme, content: &[u8]) -> Result<Vec<u8>> {
        self.sign_with(scheme, content)
    }
}

// ---- ECDSA --------------------------------------------------------------------------------------------------------

/// HMAC over the hash `H` for RFC 6979, from [`crate::hmac`].
struct HmacFor<H: Hash>(core::marker::PhantomData<H>);

impl<H: Hash> ecdsa::Hmac for HmacFor<H> {
    fn output_len(&self) -> usize {
        H::OUTPUT_LEN
    }
    fn mac(&self, key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
        let mut m = HmacOf::<H>::new(key);
        for p in parts {
            m.update(p);
        }
        m.finalize().as_bytes().to_vec()
    }
}

enum EcKey {
    P256(p256::SecretKey),
    P384(p384::SecretKey),
    P521(p521::SecretKey),
}

/// Deterministic ECDSA (RFC 6979) over a P-256, P-384 or P-521 key: `ecdsa_secp256r1_sha256`, `ecdsa_secp384r1_sha384` or `ecdsa_secp521r1_sha512`,
/// the DER `ECDSA-Sig-Value` on the wire.
///
/// Implements [`crate::tls12_server::Signer`] (kind [`SignerKind::Ecdsa`]) and [`crate::tls13_server::Signer`]. No randomness is
/// needed.
pub struct EcdsaSigner {
    key: EcKey,
    schemes: [SignatureScheme; 1],
}

impl fmt::Debug for EcdsaSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "EcdsaSigner(scheme {:#06x}, key redacted)",
            self.schemes[0].0
        )
    }
}

impl EcdsaSigner {
    /// A P-256 signer (`ecdsa_secp256r1_sha256`).
    #[must_use]
    pub fn p256(key: p256::SecretKey) -> Self {
        Self {
            key: EcKey::P256(key),
            schemes: [SignatureScheme::ECDSA_SECP256R1_SHA256],
        }
    }

    /// A P-384 signer (`ecdsa_secp384r1_sha384`).
    #[must_use]
    pub fn p384(key: p384::SecretKey) -> Self {
        Self {
            key: EcKey::P384(key),
            schemes: [SignatureScheme::ECDSA_SECP384R1_SHA384],
        }
    }

    /// A P-521 signer (`ecdsa_secp521r1_sha512`).
    #[must_use]
    pub fn p521(key: p521::SecretKey) -> Self {
        Self {
            key: EcKey::P521(key),
            schemes: [SignatureScheme::ECDSA_SECP521R1_SHA512],
        }
    }

    /// Signs `content` with `scheme`, which must be the signer's own.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] for any other scheme.
    pub fn sign_with(&mut self, scheme: SignatureScheme, content: &[u8]) -> Result<Vec<u8>> {
        if scheme != self.schemes[0] {
            return Err(Error::Unsupported("signature scheme for this signer"));
        }
        match &self.key {
            EcKey::P256(k) => {
                let digest = Sha256::digest(content);
                let raw = ecdsa::p256::sign_deterministic(
                    k,
                    digest.as_bytes(),
                    &HmacFor::<Sha256>(core::marker::PhantomData),
                )?;
                ecdsa::p256::encode_der(&raw).map_err(Into::into)
            }
            EcKey::P384(k) => {
                let digest = Sha384::digest(content);
                let raw = ecdsa::p384::sign_deterministic(
                    k,
                    digest.as_bytes(),
                    &HmacFor::<Sha384>(core::marker::PhantomData),
                )?;
                ecdsa::p384::encode_der(&raw).map_err(Into::into)
            }
            EcKey::P521(k) => {
                let digest = Sha512::digest(content);
                let raw = ecdsa::p521::sign_deterministic(
                    k,
                    digest.as_bytes(),
                    &HmacFor::<Sha512>(core::marker::PhantomData),
                )?;
                ecdsa::p521::encode_der(&raw).map_err(Into::into)
            }
        }
    }
}

impl Signer12 for EcdsaSigner {
    fn kind(&self) -> SignerKind {
        SignerKind::Ecdsa
    }
    fn schemes(&self) -> &[SignatureScheme] {
        &self.schemes
    }
    fn sign(&mut self, scheme: SignatureScheme, content: &[u8]) -> Result<Vec<u8>> {
        self.sign_with(scheme, content)
    }
}

impl Signer13 for EcdsaSigner {
    fn scheme(&self) -> SignatureScheme {
        self.schemes[0]
    }
    fn sign(&mut self, content: &[u8]) -> Result<Vec<u8>> {
        let scheme = self.schemes[0];
        self.sign_with(scheme, content)
    }
}

// ---- ML-DSA -------------------------------------------------------------------------------------------------------

/// The TLS scheme of an ML-DSA parameter set (`draft-ietf-tls-mldsa-06` section 3, work in progress).
const fn mldsa_scheme(set: ParameterSet) -> SignatureScheme {
    match set {
        ParameterSet::MlDsa44 => SignatureScheme::MLDSA44,
        ParameterSet::MlDsa65 => SignatureScheme::MLDSA65,
        ParameterSet::MlDsa87 => SignatureScheme::MLDSA87,
    }
}

/// ML-DSA (FIPS 204 Algorithm 2, `ML-DSA.Sign`, pure, with the empty context string) over an [`MlDsaKey`], for a TLS 1.3
/// or DTLS 1.3 `CertificateVerify` (`draft-ietf-tls-mldsa-06` section 3.2, work in progress). HashML-DSA is never used.
///
/// Implements [`crate::tls13_server::Signer`] (a server credential) and [`ClientSigner`] (a client certificate). It has
/// no [`crate::tls12_server::Signer`]: the schemes are not defined for TLS 1.2. The certificate's key must be the
/// public key of this key; the crate cannot check that.
pub struct MlDsaSigner {
    key: MlDsaKey,
    /// `None` for the deterministic variant.
    rng: Option<Box<dyn Random + Send>>,
    schemes: [SignatureScheme; 1],
}

impl fmt::Debug for MlDsaSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "MlDsaSigner(scheme {:#06x}, key redacted)",
            self.schemes[0].0
        )
    }
}

impl MlDsaSigner {
    /// A hedged signer: each signature draws fresh randomness from `rng`, and a failing source is an error.
    #[must_use]
    pub fn new(key: MlDsaKey, rng: Box<dyn Random + Send>) -> Self {
        let schemes = [mldsa_scheme(key.parameter_set())];
        Self {
            key,
            rng: Some(rng),
            schemes,
        }
    }

    /// The deterministic variant (FIPS 204 section 3.4), which needs no random source.
    #[must_use]
    pub fn deterministic(key: MlDsaKey) -> Self {
        let schemes = [mldsa_scheme(key.parameter_set())];
        Self {
            key,
            rng: None,
            schemes,
        }
    }

    /// Signs `content` with `scheme`, which must be the one of the key's parameter set.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] for any other scheme, [`Error::Invalid`] when the random source fails.
    pub fn sign_with(&mut self, scheme: SignatureScheme, content: &[u8]) -> Result<Vec<u8>> {
        if scheme != self.schemes[0] {
            return Err(Error::Unsupported("signature scheme for this signer"));
        }
        let signature = match self.rng.as_mut() {
            Some(rng) => self.key.sign(content, b"", &mut |out: &mut [u8]| {
                rng.fill(out)
                    .map_err(|_| cryptokit::Error::Invalid("random source failed"))
            }),
            None => self.key.sign_deterministic(content, b""),
        };
        Ok(signature?)
    }
}

impl Signer13 for MlDsaSigner {
    fn scheme(&self) -> SignatureScheme {
        self.schemes[0]
    }
    fn sign(&mut self, content: &[u8]) -> Result<Vec<u8>> {
        let scheme = self.schemes[0];
        self.sign_with(scheme, content)
    }
}

impl ClientSigner for MlDsaSigner {
    fn schemes(&self) -> &[SignatureScheme] {
        &self.schemes
    }
    fn sign(&mut self, scheme: SignatureScheme, content: &[u8]) -> Result<Vec<u8>> {
        self.sign_with(scheme, content)
    }
}
