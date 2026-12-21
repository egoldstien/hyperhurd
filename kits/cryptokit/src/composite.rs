//! Composite signatures: ML-DSA together with EdDSA, as OpenPGP defines them (RFC 9980 section 5).
//!
//! `ML-DSA-65 + Ed25519` (algorithm ID 30) and `ML-DSA-87 + Ed448` (algorithm ID 31). A composite signature is the EdDSA
//! signature (64 or 114 octets) and then the ML-DSA signature (3309 or 4627 octets); both are made over the same `dataDigest`
//! (the hash of RFC 9580 section 5.2.4, which the caller computes) as the message, EdDSA with an empty context (PureEdDSA)
//! and ML-DSA hedged with an empty context. **Both must verify** (section 5.2.3), and the digest must be at least 256 bits
//! (section 5.3.1), which sign and verify here enforce.
//!
//! The secret key is the EdDSA secret key (32 or 57 octets) and the 32-octet ML-DSA seed `xi`; the public key is the EdDSA
//! public key and then the ML-DSA public key (sections 5.3.2.1 and 5.3.2.2).
//!
//! `draft-ietf-lamps-pq-composite-sigs` (the X.509 composites with RSA-PSS, RSA-PKCS1, ECDSA, and the context
//! `Prefix`/`Label` message representative) was **not served** to the author, so none of it is built here
//! (`docs/notes/hybrid.md`). In the `fips-mode` the operations are refused: no NIST text on composite signatures was read and
//! there is no self-test for this construction. **This crate is not FIPS validated.**

#![allow(
    clippy::doc_markdown,
    reason = "algorithm and standard names (OpenPGP, EdDSA, ML-KEM, ML-DSA) are prose, not code"
)]

use alloc::vec::Vec;

use crate::ct::Secret;
use crate::error::{Error, Result};
use crate::mldsa::{self, MlDsaKey, ParameterSet as MlDsaSet};
use crate::policy::{Alg, Policy};
use crate::random::Random;
use crate::{ed448, ed25519};

/// The smallest digest a composite signature may cover, in octets (RFC 9980 section 5.3.1: at least 256 bits).
pub const MIN_DIGEST_LEN: usize = 32;

/// An OpenPGP composite signature scheme (RFC 9980 sections 5.1 and 5.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OpenPgpSig {
    /// ML-DSA-65 + Ed25519, algorithm ID 30.
    MlDsa65Ed25519,
    /// ML-DSA-87 + Ed448, algorithm ID 31.
    MlDsa87Ed448,
}

impl OpenPgpSig {
    /// The OpenPGP public-key algorithm ID (Tables 6 and 7).
    #[must_use]
    pub const fn algorithm_id(self) -> u8 {
        match self {
            Self::MlDsa65Ed25519 => 30,
            Self::MlDsa87Ed448 => 31,
        }
    }

    /// The scheme for an algorithm ID.
    #[must_use]
    pub const fn from_algorithm_id(id: u8) -> Option<Self> {
        match id {
            30 => Some(Self::MlDsa65Ed25519),
            31 => Some(Self::MlDsa87Ed448),
            _ => None,
        }
    }

    /// The ML-DSA parameter set.
    #[must_use]
    pub const fn mldsa(self) -> MlDsaSet {
        match self {
            Self::MlDsa65Ed25519 => MlDsaSet::MlDsa65,
            Self::MlDsa87Ed448 => MlDsaSet::MlDsa87,
        }
    }

    /// The length of the EdDSA public key, secret key and signature parts: (32, 32, 64) or (57, 57, 114).
    #[must_use]
    pub const fn eddsa_lens(self) -> (usize, usize, usize) {
        match self {
            Self::MlDsa65Ed25519 => (
                ed25519::PUBLIC_KEY_LEN,
                ed25519::SEED_LEN,
                ed25519::SIGNATURE_LEN,
            ),
            Self::MlDsa87Ed448 => (ed448::PUBLIC_KEY_LEN, ed448::SEED_LEN, ed448::SIGNATURE_LEN),
        }
    }

    /// The public key material: EdDSA key then ML-DSA key, 1984 or 2649 octets.
    #[must_use]
    pub fn public_key_len(self) -> usize {
        self.eddsa_lens().0 + self.mldsa().public_key_len()
    }

    /// The secret key material: EdDSA secret key then the 32-octet seed, 64 or 89 octets.
    #[must_use]
    pub const fn secret_key_len(self) -> usize {
        self.eddsa_lens().1 + 32
    }

    /// The signature: EdDSA then ML-DSA, 3373 or 4741 octets.
    #[must_use]
    pub fn signature_len(self) -> usize {
        self.eddsa_lens().2 + self.mldsa().signature_len()
    }

    /// Whether `policy` allows the scheme: [`Alg::CompositeSig`], and each component's own member and floor.
    ///
    /// # Errors
    ///
    /// [`Error::Policy`].
    pub fn check_under_policy(self, policy: &Policy) -> Result<()> {
        policy.check_alg(Alg::CompositeSig)?;
        policy.check_alg(Alg::MlDsa)?;
        self.mldsa().check_under_policy(policy)?;
        match self {
            Self::MlDsa65Ed25519 => policy.check_alg(Alg::Ed25519),
            Self::MlDsa87Ed448 => policy.check_alg(Alg::Ed448),
        }
    }
}

#[cfg_attr(not(feature = "fips-mode"), allow(clippy::unnecessary_wraps))]
fn gate() -> Result<()> {
    #[cfg(feature = "fips-mode")]
    crate::fips::restrict(
        false,
        "FIPS mode: composite signatures are refused (no NIST text on them was read, and there is no self-test)",
    )?;
    Ok(())
}

fn check_digest(digest: &[u8]) -> Result<()> {
    if digest.len() < MIN_DIGEST_LEN {
        return Err(Error::Invalid(
            "a composite signature covers a digest of at least 256 bits",
        ));
    }
    Ok(())
}

/// Secret key material in the encoding of a secret key packet. Redacted from `Debug`, overwritten on drop.
pub struct SecretMaterial(Secret<Vec<u8>>);

impl SecretMaterial {
    /// The octets.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl core::fmt::Debug for SecretMaterial {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SecretMaterial(..)")
    }
}

enum Eddsa {
    Ed25519(ed25519::SecretKey),
    Ed448(ed448::SecretKey),
}

/// A composite signing key. Redacted from `Debug`, overwritten on drop.
pub struct OpenPgpSigningKey {
    scheme: OpenPgpSig,
    material: Secret<Vec<u8>>,
    eddsa: Eddsa,
    mldsa: MlDsaKey,
    public: OpenPgpVerifyingKey,
}

impl core::fmt::Debug for OpenPgpSigningKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "OpenPgpSigningKey({:?}, ..)", self.scheme)
    }
}

impl OpenPgpSigningKey {
    /// Parses the secret key material (section 5.3.2.2): the EdDSA secret key and then the ML-DSA seed, which is expanded
    /// with `ML-DSA.KeyGen_internal`.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a wrong length; [`Error::Fips`] in the mode.
    pub fn from_bytes(scheme: OpenPgpSig, bytes: &[u8]) -> Result<Self> {
        gate()?;
        if bytes.len() != scheme.secret_key_len() {
            return Err(Error::Invalid("OpenPGP composite signing key length"));
        }
        let n = scheme.eddsa_lens().1;
        let (eddsa, eddsa_public) = match scheme {
            OpenPgpSig::MlDsa65Ed25519 => {
                let mut seed = Secret::new([0u8; ed25519::SEED_LEN]);
                seed.copy_from_slice(&bytes[..n]);
                let key = ed25519::SecretKey::from_seed(*seed);
                let public = key.public_key().to_vec();
                (Eddsa::Ed25519(key), public)
            }
            OpenPgpSig::MlDsa87Ed448 => {
                let mut seed = Secret::new([0u8; ed448::SEED_LEN]);
                seed.copy_from_slice(&bytes[..n]);
                let key = ed448::SecretKey::from_seed(*seed);
                let public = key.public_key().to_vec();
                (Eddsa::Ed448(key), public)
            }
        };
        let mut xi = Secret::new([0u8; 32]);
        xi.copy_from_slice(&bytes[n..]);
        let mldsa = MlDsaKey::try_from_seed(scheme.mldsa(), &xi)?;
        let mut public_bytes = eddsa_public;
        public_bytes.extend_from_slice(mldsa.public_key().as_bytes());
        let public = OpenPgpVerifyingKey::from_bytes(scheme, &public_bytes)?;
        Ok(Self {
            scheme,
            material: Secret::new(bytes.to_vec()),
            eddsa,
            mldsa,
            public,
        })
    }

    /// A fresh key from `rng`: the EdDSA secret key and the ML-DSA seed, drawn independently (section 5.2.1).
    ///
    /// # Errors
    ///
    /// The error of `rng`; [`Error::Fips`] in the mode.
    pub fn generate(scheme: OpenPgpSig, rng: &mut dyn Random) -> Result<Self> {
        gate()?;
        let mut material = Secret::new(alloc::vec![0u8; scheme.secret_key_len()]);
        rng.fill(&mut material)
            .map_err(|_| Error::Invalid("the random source failed"))?;
        Self::from_bytes(scheme, &material)
    }

    /// The matching public key.
    #[must_use]
    pub const fn public_key(&self) -> &OpenPgpVerifyingKey {
        &self.public
    }

    /// The secret key material as a secret key packet carries it. Handle with the care owed to the key itself.
    #[must_use]
    pub fn to_bytes(&self) -> SecretMaterial {
        SecretMaterial(Secret::new(self.material.to_vec()))
    }

    /// Signs `data_digest` (section 5.2.2 steps 2 and 3): the EdDSA signature and then the hedged ML-DSA signature, both
    /// over the digest octets with an empty context. `rng` supplies the 32 octets of ML-DSA's `rnd`.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a digest under 256 bits; the error of `rng`; [`Error::Fips`] in the mode.
    pub fn sign(&self, data_digest: &[u8], rng: &mut dyn Random) -> Result<Vec<u8>> {
        gate()?;
        check_digest(data_digest)?;
        let mut rnd_source = |out: &mut [u8]| -> Result<()> {
            rng.fill(out)
                .map_err(|_| Error::Invalid("the random source failed"))
        };
        let mldsa_signature = self.mldsa.sign(data_digest, &[], &mut rnd_source)?;
        let mut out = alloc::vec::Vec::with_capacity(self.scheme.signature_len());
        match &self.eddsa {
            Eddsa::Ed25519(key) => out.extend_from_slice(&key.sign(data_digest)),
            Eddsa::Ed448(key) => out.extend_from_slice(&key.sign(data_digest)),
        }
        out.extend_from_slice(&mldsa_signature);
        Ok(out)
    }

    /// [`sign`](Self::sign) after [`OpenPgpSig::check_under_policy`].
    ///
    /// # Errors
    ///
    /// [`Error::Policy`]; otherwise as [`sign`](Self::sign).
    pub fn sign_under_policy(
        &self,
        data_digest: &[u8],
        rng: &mut dyn Random,
        policy: &Policy,
    ) -> Result<Vec<u8>> {
        self.scheme.check_under_policy(policy)?;
        self.sign(data_digest, rng)
    }
}

/// A composite verifying key: the EdDSA public key and the ML-DSA public key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenPgpVerifyingKey {
    scheme: OpenPgpSig,
    bytes: Vec<u8>,
    mldsa: mldsa::PublicKey,
}

impl OpenPgpVerifyingKey {
    /// Parses the public key material (section 5.3.2.1).
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a wrong length.
    pub fn from_bytes(scheme: OpenPgpSig, bytes: &[u8]) -> Result<Self> {
        if bytes.len() != scheme.public_key_len() {
            return Err(Error::Invalid("OpenPGP composite public key length"));
        }
        let mldsa =
            mldsa::PublicKey::from_bytes_for(scheme.mldsa(), &bytes[scheme.eddsa_lens().0..])?;
        Ok(Self {
            scheme,
            bytes: bytes.to_vec(),
            mldsa,
        })
    }

    /// The scheme.
    #[must_use]
    pub const fn scheme(&self) -> OpenPgpSig {
        self.scheme
    }

    /// The material as a public key packet carries it.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Verifies a composite signature over `data_digest` (section 5.2.3): **both** the EdDSA signature and the ML-DSA
    /// signature must verify, and the digest must be at least 256 bits. Both are checked whatever the first one's verdict
    /// (no early exit on the public data, so a failure does not say which one failed).
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a wrong signature length, a short digest, or either signature failing;
    /// [`Error::Fips`] in the mode.
    pub fn verify(&self, data_digest: &[u8], signature: &[u8]) -> Result<()> {
        gate()?;
        check_digest(data_digest)?;
        if signature.len() != self.scheme.signature_len() {
            return Err(Error::Invalid("OpenPGP composite signature length"));
        }
        let (eddsa_public_len, _, eddsa_signature_len) = self.scheme.eddsa_lens();
        let (eddsa_signature, mldsa_signature) = signature.split_at(eddsa_signature_len);
        let eddsa_public = &self.bytes[..eddsa_public_len];
        let eddsa = match self.scheme {
            OpenPgpSig::MlDsa65Ed25519 => {
                match (eddsa_public.try_into(), eddsa_signature.try_into()) {
                    (Ok(public), Ok(sig)) => ed25519::verify(public, data_digest, sig),
                    _ => Err(Error::Invalid("Ed25519 lengths")),
                }
            }
            OpenPgpSig::MlDsa87Ed448 => match (eddsa_public.try_into(), eddsa_signature.try_into())
            {
                (Ok(public), Ok(sig)) => ed448::verify(public, data_digest, sig),
                _ => Err(Error::Invalid("Ed448 lengths")),
            },
        };
        let ml = self.mldsa.verify(data_digest, &[], mldsa_signature);
        eddsa.and(ml)
    }

    /// [`verify`](Self::verify) after [`OpenPgpSig::check_under_policy`].
    ///
    /// # Errors
    ///
    /// [`Error::Policy`]; otherwise as [`verify`](Self::verify).
    pub fn verify_under_policy(
        &self,
        data_digest: &[u8],
        signature: &[u8],
        policy: &Policy,
    ) -> Result<()> {
        self.scheme.check_under_policy(policy)?;
        self.verify(data_digest, signature)
    }
}
