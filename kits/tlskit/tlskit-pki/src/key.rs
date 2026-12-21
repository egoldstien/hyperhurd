//! Private keys for a test peer: pemkit's neutral structs (`RsaPrivate`, `EcPrivate`) turned into tlskit's key
//! types, with the arithmetic that pemkit leaves to its caller.
//!
//! pemkit reads PKCS#8 `PrivateKeyInfo` (RFC 5958 §2), `RSAPrivateKey` (RFC 8017 A.1.2) and `ECPrivateKey`
//! (RFC 5915 §3) structure only. This module adds, for `rsaEncryption`, `p * q = n` and tlskit's `check_pair`
//! on `(n, e, d)`; for `id-ecPublicKey` on `secp256r1` or `secp384r1`, the exact scalar length of RFC 5915 §3¶4,
//! the range check of tlskit's `SecretKey`, and equality of an embedded `publicKey` with the point derived from
//! the scalar. Any other curve or algorithm is [`Error::Unsupported`].
//!
//! `secp521r1` is read like the other two (66-octet scalar, RFC 5915 section 3). An `id-RSASSA-PSS` PKCS#8 key
//! (RFC 4055 section 1.2: pemkit hands it over as an opaque algorithm whose `privateKey` is the same `RSAPrivateKey`)
//! becomes [`PrivateKey::RsaPss`], with the hash its `RSASSA-PSS-params` pin it to, read by x509kit and checked for
//! what a TLS `rsa_pss_pss_*` signature can honour: the hash in `hashAlgorithm` and in MGF1 equal and one of SHA-256,
//! SHA-384 and SHA-512, `trailerField` 1, and a `saltLength` no longer than the digest (RFC 9846 section 4.3.3 fixes
//! the salt of a signature at the digest length, and RFC 4055 section 3.3 makes the signature's salt at least the
//! key's). Anything else is [`Error::Unsupported`].
//!
//! An ML-DSA PKCS#8 key (`id-ml-dsa-44`, `-65`, `-87`; RFC 9881 section 6, read) becomes [`PrivateKey::MlDsa`] from any
//! of the three forms of its `privateKey`: `seed` (expanded by tlskit, FIPS 204 `ML-DSA.KeyGen_internal`),
//! `expandedKey` (tlskit recomputes the public key and refuses a key that does not hang together) and `both`, where the
//! seed consistency check of RFC 9881 section 8.2 is made (the expansion of the seed must equal `expandedKey`
//! octet for octet, compared in constant time). A `publicKey` beside any of them must be the key's own. ML-KEM and
//! SLH-DSA keys are [`Error::Unsupported`]: no TLS signature uses them here.
//!
//! Encrypted keys are refused with [`Error::EncryptedKey`]. The containers are read as strict DER, where RFC 5958
//! §2 says a receiver MUST support BER (a recorded deviation, `docs/notes/tlskit-pki.md`). Secret octets are
//! wiped by pemkit's own types on drop, and the tlskit key types redact `Debug` and zeroize on drop.

use crate::error::{Error, Result};
use pemkit::oids::NamedCurve;
use pemkit::{EcPrivate, Encoding, RsaPrivate};
use tlskit::bignum::Uint;
use tlskit::mldsa::{MlDsaKey, ParameterSet};
use tlskit::rsa::RsaPrivateKey;
use tlskit::{ct, p256, p384, p521};

/// The curve and the RSASSA-PSS hash of a key are the core's types: a certificate's public key and a private key name
/// them alike.
pub use tlskit::spki::{Curve, PssHash};

const fn named(curve: Curve) -> NamedCurve {
    match curve {
        Curve::P256 => NamedCurve::Secp256r1,
        Curve::P384 => NamedCurve::Secp384r1,
        Curve::P521 => NamedCurve::Secp521r1,
    }
}

/// `id-RSASSA-PSS` (RFC 8017 appendix A.2.3: `{ pkcs-1 10 }`) as DER OBJECT IDENTIFIER contents octets; a test pins
/// it to the dotted text 1.2.840.113549.1.1.10.
const ID_RSASSA_PSS: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a];

/// A loaded private key. `Debug` prints the kind only.
pub enum PrivateKey {
    /// An RSA key (`n`, `e`, `d`).
    Rsa(RsaPrivateKey),
    /// A P-256 key.
    P256(p256::SecretKey),
    /// A P-384 key.
    P384(p384::SecretKey),
    /// A P-521 key.
    P521(p521::SecretKey),
    /// An RSA key whose PKCS#8 algorithm is `id-RSASSA-PSS`: it may only sign with `rsa_pss_pss_*` schemes
    /// (RFC 4055 section 1.2), and, if its parameters name a hash, only that hash's scheme.
    RsaPss {
        /// The key.
        key: RsaPrivateKey,
        /// The hash the parameters pin the key to; `None` when the parameters are absent.
        hash: Option<PssHash>,
    },
    /// An ML-DSA-44, -65 or -87 key: TLS 1.3 and DTLS 1.3 signatures only (`mldsa44`, `mldsa65`, `mldsa87`).
    MlDsa(Box<MlDsaKey>),
}

impl core::fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Rsa(_) => "PrivateKey::Rsa(..)",
            Self::P256(_) => "PrivateKey::P256(..)",
            Self::P384(_) => "PrivateKey::P384(..)",
            Self::P521(_) => "PrivateKey::P521(..)",
            Self::RsaPss { .. } => "PrivateKey::RsaPss(..)",
            Self::MlDsa(_) => "PrivateKey::MlDsa(..)",
        })
    }
}

/// Load the first private key of a PEM text.
///
/// Accepts the labels `PRIVATE KEY` (PKCS#8), `RSA PRIVATE KEY` (PKCS#1) and `EC PRIVATE KEY` (SEC1); other
/// blocks (a certificate, `EC PARAMETERS`) are skipped, so a combined file works.
///
/// # Errors
///
/// [`Error::EncryptedKey`] for `ENCRYPTED PRIVATE KEY` or a legacy `Proc-Type: 4,ENCRYPTED` block,
/// [`Error::Invalid`] if no private key is present, and whatever the conversions return.
pub fn from_pem(text: &str) -> Result<PrivateKey> {
    convert(pemkit::key::parse_pem(
        text,
        pemkit::key::Options::default(),
    )?)
}

/// Load a `PrivateKeyInfo` (RFC 5958 §2). Versions 0 and 1 are accepted; attributes and an embedded public key
/// are skipped by pemkit.
///
/// # Errors
///
/// [`Error::EncryptedKey`] if the structure is an `EncryptedPrivateKeyInfo`, [`Error::Unsupported`] for another
/// algorithm or curve, [`Error::Invalid`] and [`Error::Der`] for malformed input, [`Error::KeyRejected`] if
/// tlskit refuses the key.
pub fn from_pkcs8_der(data: &[u8]) -> Result<PrivateKey> {
    convert(pemkit::key::parse_pkcs8(data, Encoding::Der)?)
}

/// Load an `RSAPrivateKey` (RFC 8017 A.1.2): version 0 only, `p * q = n`, and `(n, e, d)` consistent under
/// tlskit's own check.
///
/// # Errors
///
/// [`Error::Unsupported`] for multi-prime keys (version 1), [`Error::Invalid`] / [`Error::Der`] for malformed
/// input, [`Error::KeyRejected`] if tlskit refuses the key or the values are inconsistent.
pub fn from_rsa_pkcs1_der(data: &[u8]) -> Result<PrivateKey> {
    let k = pemkit::key::parse_rsa_pkcs1(data, Encoding::Der)?;
    rsa(&k)
}

/// Load an `ECPrivateKey` (RFC 5915 §3).
///
/// `curve_hint` is the curve named by an enclosing PKCS#8 `AlgorithmIdentifier`; if both it and the key's own
/// parameters are present they must agree, and if neither is, the key has no curve and is refused.
///
/// # Errors
///
/// [`Error::Unsupported`] for another curve, [`Error::Invalid`] / [`Error::Der`] for malformed input, a wrong
/// scalar length or a mismatched public key, [`Error::KeyRejected`] if the scalar is out of range.
pub fn from_ec_sec1_der(data: &[u8], curve_hint: Option<Curve>) -> Result<PrivateKey> {
    let hint = curve_hint.map(|c| named(c).oid());
    let k = pemkit::key::parse_ec_sec1(data, Encoding::Der, hint)?;
    ec(&k)
}

fn convert(k: pemkit::PrivateKey) -> Result<PrivateKey> {
    match k {
        pemkit::PrivateKey::Rsa(k) => rsa(&k),
        pemkit::PrivateKey::Ec(k) => ec(&k),
        pemkit::PrivateKey::Pq(k) => mldsa(&k),
        pemkit::PrivateKey::Other(o) if o.algorithm_oid == ID_RSASSA_PSS => rsa_pss(&o),
        pemkit::PrivateKey::Other(_) => Err(Error::Unsupported(
            "private key algorithm other than RSA and EC",
        )),
        _ => Err(Error::Unsupported(
            "private key kind this adapter does not know",
        )),
    }
}

/// An ML-DSA key from whichever of the RFC 9881 section 6 forms pemkit read (it has checked the lengths).
fn mldsa(k: &pemkit::pq::PqPrivate) -> Result<PrivateKey> {
    use pemkit::pq::{PqKind, PqSecret};
    let set = match k.kind {
        PqKind::MlDsa44 => ParameterSet::MlDsa44,
        PqKind::MlDsa65 => ParameterSet::MlDsa65,
        PqKind::MlDsa87 => ParameterSet::MlDsa87,
        _ => {
            return Err(Error::Unsupported(
                "post-quantum private key other than ML-DSA",
            ));
        }
    };
    let from_seed = |seed: &[u8]| -> Result<MlDsaKey> {
        let xi: &[u8; 32] = seed.try_into().map_err(|_| Error::KeyRejected)?;
        MlDsaKey::try_from_seed(set, xi).map_err(|_| Error::KeyRejected)
    };
    let key = match &k.secret {
        PqSecret::Seed(seed) => from_seed(seed)?,
        PqSecret::Expanded(e) => {
            MlDsaKey::from_private_key_bytes(set, e).map_err(|_| Error::KeyRejected)?
        }
        PqSecret::Both { seed, expanded } => {
            let key = from_seed(seed)?;
            if !ct::eq(key.private_key_bytes(), expanded) {
                return Err(Error::Invalid(
                    "ML-DSA seed and expandedKey do not match (RFC 9881 section 8.2)",
                ));
            }
            key
        }
        _ => return Err(Error::Unsupported("ML-DSA private key form")),
    };
    if k.public_key
        .as_deref()
        .is_some_and(|p| p != key.public_key().as_bytes())
    {
        return Err(Error::Invalid(
            "ML-DSA publicKey does not match the private key",
        ));
    }
    Ok(PrivateKey::MlDsa(Box::new(key)))
}

/// An `id-RSASSA-PSS` `PrivateKeyInfo` pemkit left as an opaque algorithm: the parameters are read by x509kit, the
/// `privateKey` is the same `RSAPrivateKey` as for `rsaEncryption`.
fn rsa_pss(o: &pemkit::OtherPrivate) -> Result<PrivateKey> {
    let params = match &o.parameters {
        Some(p) => Some(x509kit::PssParams::decode(p)?),
        None => None,
    };
    let hash = tlskit::spki::pss_restriction(params.as_ref())?;
    let inner = pemkit::key::parse_rsa_pkcs1(&o.private_key, Encoding::Der)?;
    match rsa(&inner)? {
        PrivateKey::Rsa(key) => Ok(PrivateKey::RsaPss { key, hash }),
        _ => Err(Error::Unsupported("private key algorithm")),
    }
}

fn rsa(k: &RsaPrivate) -> Result<PrivateKey> {
    let key = RsaPrivateKey::from_be_bytes(&k.n, &k.e, &k.d).map_err(|_| Error::KeyRejected)?;
    let pq = Uint::from_be_bytes(&k.p)
        .and_then(|p| Uint::from_be_bytes(&k.q).and_then(|q| p.mul(&q)))
        .map_err(|_| Error::KeyRejected)?;
    let n = Uint::from_be_bytes(&k.n).map_err(|_| Error::KeyRejected)?;
    if pq != n {
        return Err(Error::KeyRejected);
    }
    if !key.check_pair().map_err(|_| Error::KeyRejected)? {
        return Err(Error::KeyRejected);
    }
    Ok(PrivateKey::Rsa(key))
}

fn ec(k: &EcPrivate) -> Result<PrivateKey> {
    let (key, derived) = match NamedCurve::from_oid(&k.curve_oid) {
        Some(NamedCurve::Secp256r1) => {
            let s = p256::SecretKey::from_bytes(exact(&k.scalar, p256::SCALAR_LEN)?)
                .map_err(|_| Error::KeyRejected)?;
            let point = s.public_key().to_sec1_uncompressed().to_vec();
            (PrivateKey::P256(s), point)
        }
        Some(NamedCurve::Secp384r1) => {
            let s = p384::SecretKey::from_bytes(exact(&k.scalar, p384::SCALAR_LEN)?)
                .map_err(|_| Error::KeyRejected)?;
            let point = s.public_key().to_sec1_uncompressed().to_vec();
            (PrivateKey::P384(s), point)
        }
        Some(NamedCurve::Secp521r1) => {
            let s = p521::SecretKey::from_bytes(exact(&k.scalar, p521::SCALAR_LEN)?)
                .map_err(|_| Error::KeyRejected)?;
            let point = s.public_key().to_sec1_uncompressed().to_vec();
            (PrivateKey::P521(s), point)
        }
        _ => {
            return Err(Error::Unsupported(
                "elliptic curve other than secp256r1, secp384r1 and secp521r1",
            ));
        }
    };
    if k.public.as_deref().is_some_and(|p| p != derived.as_slice()) {
        return Err(Error::Invalid(
            "ECPrivateKey publicKey does not match the private key",
        ));
    }
    Ok(key)
}

fn exact(secret: &[u8], len: usize) -> Result<&[u8]> {
    if secret.len() == len {
        Ok(secret)
    } else {
        Err(Error::Invalid("EC private key has the wrong length"))
    }
}
