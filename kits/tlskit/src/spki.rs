//! Behind the `pki` feature: the public key of a certificate in the shape [`crate::sigverify::PublicKeyMaterial`]
//! takes, plus SHA-256 fingerprints for display and pinning.
//!
//! x509kit reads the certificate and splits the `SubjectPublicKeyInfo` (RFC 5280 §4.1, A.1); this module checks
//! what the key must be for tlskit to use it and nothing more. Nothing here decides trust: the signature on the
//! certificate is never looked at, no chain is validated, and no private key is read. The engines never call this
//! module; an [`Authenticator`](crate::auth::Authenticator) does, such as [`crate::pin::SpkiPinAuthenticator`].

use alloc::borrow::ToOwned;
use alloc::format;
use alloc::string::{String, ToString};
use core::fmt::{self, Write};

use x509kit::{KeyKind, MlDsaLevel, PointForm, PqAlgorithm, SubjectPublicKeyInfo};

use crate::auth::SignatureScheme;
use crate::base64;
use crate::mldsa::ParameterSet;
use crate::sigverify::{self, PublicKeyMaterial};
use crate::{p256, p384, p521, sha2};

/// Why a certificate or a public key was not read, or a pin not taken. No variant carries input octets or secrets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// x509kit refused the certificate or the stand-alone `SubjectPublicKeyInfo`.
    Certificate(x509kit::Error),
    /// The certificate or `SubjectPublicKeyInfo` was read, but the DER inside its public key was refused.
    KeyEncoding(x509kit::Error),
    /// Not what was asked for: a malformed key, a pin text that is not one, an empty pin set.
    Invalid(&'static str),
    /// Well formed but outside what tlskit handles (an algorithm, a curve, a compressed point ...).
    Unsupported(&'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Certificate(e) => write!(f, "certificate: {e}"),
            Self::KeyEncoding(e) => write!(f, "public key encoding: {e}"),
            Self::Invalid(s) => write!(f, "invalid structure: {s}"),
            Self::Unsupported(s) => write!(f, "unsupported: {s}"),
        }
    }
}

impl core::error::Error for Error {}

impl From<x509kit::Error> for Error {
    fn from(e: x509kit::Error) -> Self {
        Self::Certificate(e)
    }
}

/// The result type of this module and of [`crate::pin`].
pub type Result<T> = core::result::Result<T, Error>;

/// The three curves tlskit can verify and sign on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Curve {
    /// `secp256r1` (NIST P-256).
    P256,
    /// `secp384r1` (NIST P-384).
    P384,
    /// `secp521r1` (NIST P-521).
    P521,
}

/// The hash an `id-RSASSA-PSS` key is pinned to by its parameters, which is the hash of one `rsa_pss_pss_*` scheme.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PssHash {
    /// SHA-256: `rsa_pss_pss_sha256` (0x0809).
    Sha256,
    /// SHA-384: `rsa_pss_pss_sha384` (0x080a).
    Sha384,
    /// SHA-512: `rsa_pss_pss_sha512` (0x080b).
    Sha512,
}

impl PssHash {
    /// The `rsa_pss_pss_*` scheme of this hash (RFC 9846 section 4.3.3).
    #[must_use]
    pub const fn scheme(self) -> SignatureScheme {
        match self {
            Self::Sha256 => sigverify::RSA_PSS_PSS_SHA256,
            Self::Sha384 => sigverify::RSA_PSS_PSS_SHA384,
            Self::Sha512 => sigverify::RSA_PSS_PSS_SHA512,
        }
    }

    /// The digest length in octets, which is also the salt length of a TLS signature.
    #[must_use]
    pub const fn digest_len(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }
}

/// What an `id-RSASSA-PSS` key's `RSASSA-PSS-params` allow for a TLS signature, `None` when the parameters are
/// absent (RFC 4055 section 3.1 and 1.2: no restriction).
///
/// The limits are what a TLS `rsa_pss_pss_*` signature can honour: one hash, SHA-256, SHA-384 or SHA-512, in
/// `hashAlgorithm` and in MGF1, `trailerField` 1, and a `saltLength` no longer than the digest (RFC 9846 section 4.3.3
/// fixes the salt of a signature at the digest length, and RFC 4055 section 3.3 makes the signature's salt at least the
/// key's).
///
/// # Errors
///
/// [`Error::Unsupported`] for parameters TLS cannot satisfy.
pub fn pss_restriction(params: Option<&x509kit::PssParams<'_>>) -> Result<Option<PssHash>> {
    use x509kit::{HashAlgorithm, MaskGen};
    let Some(p) = params else { return Ok(None) };
    p.check().map_err(|_| {
        Error::Unsupported(
            "RSASSA-PSS parameters outside RFC 8017 appendix A.2.3 (hash, MGF1, trailer)",
        )
    })?;
    let hash = match p.hash {
        HashAlgorithm::Sha256 => PssHash::Sha256,
        HashAlgorithm::Sha384 => PssHash::Sha384,
        HashAlgorithm::Sha512 => PssHash::Sha512,
        _ => {
            return Err(Error::Unsupported(
                "RSASSA-PSS key restricted to a hash with no rsa_pss_pss scheme",
            ));
        }
    };
    if p.mask_gen != MaskGen::Mgf1(p.hash) {
        return Err(Error::Unsupported(
            "RSASSA-PSS key whose MGF1 hash differs from its message hash",
        ));
    }
    if p.salt_length > hash.digest_len() as u64 {
        return Err(Error::Unsupported(
            "RSASSA-PSS key with a saltLength above the digest length",
        ));
    }
    Ok(Some(hash))
}

/// A public key in the shape the verification helper takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PublicKey<'a> {
    /// RSA: big-endian modulus and exponent without leading zero octets.
    Rsa {
        /// The modulus `n`.
        modulus: &'a [u8],
        /// The public exponent `e`.
        exponent: &'a [u8],
    },
    /// RSA under the `id-RSASSA-PSS` OID (RFC 4055 section 1.2): the same `RSAPublicKey`, but the key may only
    /// verify RSASSA-PSS, and, when its parameters name a hash, only with that hash (a TLS `rsa_pss_pss_*` scheme,
    /// RFC 9846 section 4.3.3).
    RsaPss {
        /// The modulus `n`.
        modulus: &'a [u8],
        /// The public exponent `e`.
        exponent: &'a [u8],
        /// The hash the key's parameters pin it to; `None` when the parameters are absent.
        hash: Option<PssHash>,
    },
    /// An uncompressed SEC1 point on `curve`, checked to lie on the curve.
    Ec {
        /// The named curve.
        curve: Curve,
        /// `04 || X || Y`.
        point: &'a [u8],
    },
    /// An ML-DSA public key (RFC 9881 section 4: the FIPS 204 encoding, parameters absent).
    MlDsa {
        /// The parameter set the algorithm identifier names.
        set: ParameterSet,
        /// The encoded public key, of the set's length.
        key: &'a [u8],
    },
}

impl<'a> PublicKey<'a> {
    /// The value [`crate::sigverify::verify`] takes.
    #[must_use]
    pub const fn material(&self) -> PublicKeyMaterial<'a> {
        match *self {
            Self::Rsa { modulus, exponent }
            | Self::RsaPss {
                modulus, exponent, ..
            } => PublicKeyMaterial::Rsa { modulus, exponent },
            Self::Ec { point, .. } => PublicKeyMaterial::Ec(point),
            Self::MlDsa { key, .. } => PublicKeyMaterial::MlDsa(key),
        }
    }

    /// Whether a handshake signature of `scheme` may be checked under this key at all, before any arithmetic.
    ///
    /// RFC 9846 section 4.3.3 says the keys in certificates MUST be of the type the scheme needs, "a particular
    /// issue for RSA keys and PSS signatures": an `rsaEncryption` key goes with `rsa_pss_rsae_*` (and, in TLS 1.2,
    /// `rsa_pkcs1_*`) and never with `rsa_pss_pss_*`; an `id-RSASSA-PSS` key goes with `rsa_pss_pss_*` only (RFC 4055
    /// section 1.2: it MUST only be used for RSASSA-PSS), and with the one hash its parameters name, if they name
    /// one. An EC key goes with an ECDSA scheme (which curve, and which hash, is [`crate::sigverify`]'s decision).
    /// The legacy pseudo-scheme of TLS 1.0 and 1.1 (`LEGACY_RSA_MD5_SHA1`) is admitted for an `rsaEncryption` key.
    #[must_use]
    pub fn admits_scheme(&self, scheme: SignatureScheme) -> bool {
        match *self {
            Self::Rsa { .. } => matches!(
                scheme.0,
                0x0401 | 0x0501 | 0x0601 | 0x0201 | 0x0804..=0x0806 | 0xFE01
            ),
            Self::RsaPss { hash: None, .. } => matches!(scheme.0, 0x0809..=0x080b),
            Self::RsaPss { hash: Some(h), .. } => scheme == h.scheme(),
            Self::Ec { .. } => matches!(scheme.0, 0x0403 | 0x0503 | 0x0603 | 0x0203),
            // `draft-ietf-tls-mldsa` section 3.2: the certificate's AlgorithmIdentifier is the scheme's.
            Self::MlDsa { set, .. } => {
                scheme
                    == match set {
                        ParameterSet::MlDsa44 => SignatureScheme::MLDSA44,
                        ParameterSet::MlDsa65 => SignatureScheme::MLDSA65,
                        ParameterSet::MlDsa87 => SignatureScheme::MLDSA87,
                    }
            }
        }
    }

    /// A short description for display: `RSA 2048 bits` or `EC P-256`.
    #[must_use]
    pub fn describe(&self) -> String {
        match *self {
            Self::Rsa { modulus, .. } => {
                let lead = modulus
                    .first()
                    .map_or(0, |b| 8 - b.leading_zeros() as usize);
                format!("RSA {} bits", (modulus.len().saturating_sub(1)) * 8 + lead)
            }
            Self::Ec {
                curve: Curve::P256, ..
            } => "EC P-256".to_owned(),
            Self::RsaPss {
                modulus, exponent, ..
            } => Self::Rsa { modulus, exponent }
                .describe()
                .replacen("RSA", "RSA-PSS", 1),
            Self::Ec {
                curve: Curve::P384, ..
            } => "EC P-384".to_owned(),
            Self::Ec {
                curve: Curve::P521, ..
            } => "EC P-521".to_owned(),
            Self::MlDsa { set, .. } => set.name().to_owned(),
        }
    }
}

/// The `subjectPublicKeyInfo` encoding of a DER certificate, a subslice of `cert_der`.
///
/// # Errors
///
/// [`Error::Certificate`] if x509kit refuses the certificate.
pub fn spki_of_certificate(cert_der: &[u8]) -> Result<&[u8]> {
    Ok(x509kit::read(cert_der)?.tbs.spki.encoding)
}

/// This crate's name for what x509kit's key accessors refuse, so the messages callers match on stay stable.
/// `rsa` selects the wording for a key-parameter failure.
fn key_error(e: x509kit::Error, rsa: bool) -> Error {
    use x509kit::StructureKind as K;
    match e {
        x509kit::Error::Der(_) => Error::KeyEncoding(e),
        x509kit::Error::Structure(s) => match s.kind {
            K::WrongKeyAlgorithm => {
                Error::Unsupported("public key algorithm other than RSA and EC")
            }
            K::KeyParameters if rsa => Error::Invalid("rsaEncryption parameters must be NULL"),
            K::KeyParameters => Error::Invalid("id-ecPublicKey needs a namedCurve"),
            K::KeyBitString => Error::Invalid("subjectPublicKey is not a whole-octet BIT STRING"),
            K::PointFormat => Error::Invalid("EC point must start with 04"),
            K::NotPositive => Error::Invalid("RSA modulus or exponent is not positive"),
            _ => Error::Invalid("RSAPublicKey needs two positive INTEGERs"),
        },
    }
}

/// An `id-RSASSA-PSS` key: the parameters (absent, or `RSASSA-PSS-params` that a TLS signature can honour), then the
/// `RSAPublicKey`. Any other algorithm identifier is unsupported.
fn pss_public_key<'a>(spki: &SubjectPublicKeyInfo<'a>) -> Result<PublicKey<'a>> {
    if !x509kit::oids::is(&spki.algorithm.oid, x509kit::oids::ID_RSASSA_PSS) {
        return Err(Error::Unsupported(
            "public key algorithm other than RSA and EC",
        ));
    }
    let params = spki
        .algorithm
        .parameters
        .map(|p| {
            x509kit::PssParams::decode(p)
                .map_err(|_| Error::Invalid("RSASSA-PSS-params are malformed"))
        })
        .transpose()?;
    let hash = pss_restriction(params.as_ref())?;
    let k = spki.rsa_pss_public_key().map_err(|e| key_error(e, true))?;
    Ok(PublicKey::RsaPss {
        modulus: k.key.modulus_magnitude(),
        exponent: k.key.exponent_magnitude(),
        hash,
    })
}

/// Interpret a `SubjectPublicKeyInfo` as a key tlskit can verify with.
///
/// The structure is read by x509kit ([`SubjectPublicKeyInfo::rsa_public_key`] and
/// [`SubjectPublicKeyInfo::ec_public_key`]); what is checked here is what tlskit needs and x509kit leaves to the
/// caller. RSA needs `rsaEncryption` with NULL parameters (RFC 8017 A.1), or `id-RSASSA-PSS` with absent or
/// well-formed `RSASSA-PSS-params` (RFC 4055 §1.2, §3.1) that name a hash with a `rsa_pss_pss_*` scheme (SHA-256,
/// SHA-384, SHA-512), the same hash in MGF1, trailer 1 and a salt no longer than the digest (see
/// [`pss_restriction`]). An EC key needs `id-ecPublicKey` with a `namedCurve` of `secp256r1`, `secp384r1` or
/// `secp521r1` (RFC 5480 §2.1.1) and an uncompressed point (RFC 5480 §2.2);
/// an ML-DSA key needs one of the three `id-ml-dsa-*` identifiers with absent parameters and a key of its length
/// (RFC 9881 sections 2 and 4);
/// compressed points are refused as unsupported because [`PublicKeyMaterial::Ec`] takes the uncompressed form,
/// and the point must have the curve's length and lie on the curve (tlskit's own `p256`, `p384` and `p521`).
///
/// # Errors
///
/// [`Error::Unsupported`] for another algorithm, curve or a compressed point; [`Error::Invalid`] for a
/// malformed key; [`Error::KeyEncoding`] for an encoding berkit refuses.
pub fn public_key<'a>(spki: &SubjectPublicKeyInfo<'a>) -> Result<PublicKey<'a>> {
    match spki.kind() {
        KeyKind::Rsa => {
            let k = spki.rsa_public_key().map_err(|e| key_error(e, true))?;
            Ok(PublicKey::Rsa {
                modulus: k.modulus_magnitude(),
                exponent: k.exponent_magnitude(),
            })
        }
        KeyKind::Ec { .. } => {
            let k = spki.ec_public_key().map_err(|e| key_error(e, false))?;
            let (curve, len) = match k.curve {
                x509kit::Curve::Secp256r1 => (Curve::P256, p256::POINT_LEN),
                x509kit::Curve::Secp384r1 => (Curve::P384, p384::POINT_LEN),
                x509kit::Curve::Secp521r1 => (Curve::P521, p521::POINT_LEN),
                _ => {
                    return Err(Error::Unsupported(
                        "elliptic curve other than secp256r1, secp384r1 and secp521r1",
                    ));
                }
            };
            if k.form == PointForm::Compressed {
                return Err(Error::Unsupported("compressed EC point"));
            }
            if k.point.len() != len {
                return Err(Error::Invalid("EC point has the wrong length"));
            }
            let on_curve = match curve {
                Curve::P256 => p256::PublicKey::from_sec1_uncompressed(k.point).is_ok(),
                Curve::P384 => p384::PublicKey::from_sec1_uncompressed(k.point).is_ok(),
                Curve::P521 => p521::PublicKey::from_sec1_uncompressed(k.point).is_ok(),
            };
            if !on_curve {
                return Err(Error::Invalid("EC point is not on the curve"));
            }
            Ok(PublicKey::Ec {
                curve,
                point: k.point,
            })
        }
        _ => match PqAlgorithm::from_oid(&spki.algorithm.oid) {
            Some(PqAlgorithm::MlDsa(level)) => {
                let k = spki
                    .pq_public_key()
                    .map_err(|_| Error::Invalid("ML-DSA public key"))?;
                let set = match level {
                    MlDsaLevel::L44 => ParameterSet::MlDsa44,
                    MlDsaLevel::L65 => ParameterSet::MlDsa65,
                    MlDsaLevel::L87 => ParameterSet::MlDsa87,
                };
                Ok(PublicKey::MlDsa { set, key: k.bytes })
            }
            _ => pss_public_key(spki),
        },
    }
}

/// [`public_key`] of a stand-alone DER `SubjectPublicKeyInfo` (the content of a `PUBLIC KEY` PEM block),
/// read with [`SubjectPublicKeyInfo::decode`]: exactly one element.
///
/// # Errors
///
/// [`Error::Certificate`] if x509kit refuses the encoding, then as [`public_key`].
pub fn public_key_of_spki_der(spki_der: &[u8]) -> Result<PublicKey<'_>> {
    public_key(&SubjectPublicKeyInfo::decode(spki_der)?)
}

/// [`public_key`] of the certificate in `cert_der`.
///
/// # Errors
///
/// [`Error::Certificate`] if x509kit refuses the certificate, then as [`public_key`].
pub fn public_key_of_certificate(cert_der: &[u8]) -> Result<PublicKey<'_>> {
    public_key(&x509kit::read(cert_der)?.tbs.spki)
}

/// SHA-256 of `data` (a certificate encoding, or an SPKI encoding).
#[must_use]
pub fn fingerprint_sha256(data: &[u8]) -> [u8; 32] {
    sha2::sha256(data)
}

/// SHA-256 over the `subjectPublicKeyInfo` of a DER certificate (the usual public key pin).
///
/// # Errors
///
/// As [`spki_of_certificate`].
pub fn spki_fingerprint_of_certificate(cert_der: &[u8]) -> Result<[u8; 32]> {
    Ok(sha2::sha256(spki_of_certificate(cert_der)?))
}

/// `AB:CD:...` upper-case hex, the text `openssl x509 -fingerprint` prints.
#[must_use]
pub fn colon_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 3);
    for (i, b) in bytes.iter().enumerate() {
        if i > 0 {
            s.push(':');
        }
        let _ = write!(s, "{b:02X}");
    }
    s
}

/// Base64 of a SHA-256 digest, the text a public key pin is written in.
#[must_use]
pub fn pin_text(digest: &[u8; 32]) -> String {
    base64::encode(digest)
}

/// Upper-case hex with no separator.
#[must_use]
pub fn hex_upper(bytes: &[u8]) -> String {
    x509kit::display::Hex(bytes).to_string()
}
