//! The stand-alone `SubjectPublicKeyInfo` container (the `PUBLIC KEY` PEM block, RFC 7468 §13) and the bare PKCS #1
//! `RSAPublicKey` (the `RSA PUBLIC KEY` block, a convention), as neutral structs.
//!
//! **What this module is for, and what it is not.** [`PublicKeyInfo`] is the three pieces of RFC 5280 Appendix A.1¶81
//! (`algorithm`, `subjectPublicKey`; the `AlgorithmIdentifier` of Appendix A.1¶88 split into its OID and its optional
//! `parameters`), owned, with no interpretation: it does not know that `id-ecPublicKey` parameters are a curve, that an
//! RSA key holds an `RSAPublicKey`, or that an Ed25519 key is 32 octets. Typed interpretation of the key bits lives in
//! `x509kit` (`SubjectPublicKeyInfo::decode`, `rsa_public_key`, `ec_public_key`), which borrows its input, has no PEM
//! layer and no writer; `pemkit` must not depend on it. The three constructors ([`PublicKeyInfo::from_rsa`],
//! [`PublicKeyInfo::from_ec`], [`PublicKeyInfo::from_curve`]) build the pieces for the algorithms whose public
//! encodings RFC 8017 A.1.1, RFC 5480 §2.1.1 and §2.2, and RFC 8410 §4 give. The decision record is
//! `docs/notes/spki.md`.
//!
//! **Encodings.** As for the private keys: strict DER by default, BER on request ([`Encoding`]); RFC 7468 §13¶1 says
//! the encoded data MUST be BER, DER preferred. Nothing here is secret, so nothing is wiped.

use crate::der;
use crate::error::KeyError;
use crate::key::{Encoding, Options, read_blocks};
use crate::label::Label;
use crate::oids::{self, CurveKind};
use crate::pem;
use crate::pq::PqKind;
use alloc::string::String;
use alloc::vec::Vec;
use berkit::Mode;
use berkit::oid::ObjectIdentifier;

/// A `SubjectPublicKeyInfo` as its pieces.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicKeyInfo {
    /// The `algorithm` OID as DER contents octets (see [`oids::dotted`]).
    pub algorithm_oid: Vec<u8>,
    /// The `parameters` element of the `AlgorithmIdentifier`, whole (tag, length and value), if present.
    pub parameters: Option<Vec<u8>>,
    /// The octets of `subjectPublicKey`: a BIT STRING of whole octets (no unused bits) and not empty.
    pub key_bits: Vec<u8>,
}

/// A PKCS #1 `RSAPublicKey` (RFC 8017 A.1.1), both numbers as big-endian magnitudes without leading zero octets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RsaPublic {
    /// The modulus `n`.
    pub n: Vec<u8>,
    /// The public exponent `e`.
    pub e: Vec<u8>,
}

fn nonzero(v: &[u8]) -> bool {
    v.iter().any(|&b| b != 0)
}

impl PublicKeyInfo {
    /// The `rsaEncryption` key of `key`: NULL parameters (RFC 8017 A.1¶2) and the DER `RSAPublicKey` as the key
    /// bits.
    ///
    /// # Errors
    ///
    /// [`KeyError::Invalid`] if a number is zero.
    pub fn from_rsa(key: &RsaPublic) -> Result<Self, KeyError> {
        Ok(Self {
            algorithm_oid: oids::RSA_ENCRYPTION.to_vec(),
            parameters: Some(der::wrap(&der::NULL, &[]).0.clone()),
            key_bits: rsa_public_der(key)?,
        })
    }

    /// The `id-ecPublicKey` key on the named curve `curve_oid` (OID contents octets), with `point`, an `ECPoint`
    /// (RFC 5480 §2.2), as the key bits. The parameters are the `namedCurve` OID (RFC 5480 §2.1.1¶5).
    ///
    /// # Errors
    ///
    /// [`KeyError::Invalid`] for a curve that is not a valid OID or a point not starting `02`, `03` or `04`.
    pub fn from_ec(curve_oid: &[u8], point: &[u8]) -> Result<Self, KeyError> {
        check_oid(curve_oid, "EC curve is not an OBJECT IDENTIFIER")?;
        if !matches!(point.first(), Some(0x02..=0x04)) {
            return Err(KeyError::Invalid("EC public key is not an ECPoint"));
        }
        Ok(Self {
            algorithm_oid: oids::EC_PUBLIC_KEY.to_vec(),
            parameters: Some(der::wrap(&der::OID, curve_oid).0.clone()),
            key_bits: point.to_vec(),
        })
    }

    /// The RFC 8410 key of `kind` with no parameters (RFC 8410 §3¶7) and `key` as the key bits (§4¶4).
    ///
    /// # Errors
    ///
    /// [`KeyError::Invalid`] if `key` is not [`CurveKind::public_len`] octets.
    pub fn from_curve(kind: CurveKind, key: &[u8]) -> Result<Self, KeyError> {
        if key.len() != kind.public_len() {
            return Err(KeyError::Invalid(
                "public key has the wrong length for its algorithm",
            ));
        }
        Ok(Self {
            algorithm_oid: kind.oid().to_vec(),
            parameters: None,
            key_bits: key.to_vec(),
        })
    }

    /// The ML-DSA, ML-KEM or SLH-DSA key of `kind` with no parameters (RFC 9881 §2¶8, RFC 9935 §3¶6, RFC 9909 §3¶11)
    /// and `key` as the key bits (the raw key, RFC 9881 §4¶6).
    ///
    /// # Errors
    ///
    /// [`KeyError::Invalid`] if `key` is not [`PqKind::public_len`] octets.
    pub fn from_pq(kind: PqKind, key: &[u8]) -> Result<Self, KeyError> {
        if key.len() != kind.public_len() {
            return Err(KeyError::Invalid(
                "public key has the wrong length for its algorithm",
            ));
        }
        Ok(Self {
            algorithm_oid: kind.oid().to_vec(),
            parameters: None,
            key_bits: key.to_vec(),
        })
    }
}

fn check_oid(contents: &[u8], what: &'static str) -> Result<(), KeyError> {
    ObjectIdentifier::decode(contents, Mode::Der)
        .map(|_| ())
        .map_err(|_| KeyError::Invalid(what))
}

fn rsa_public_der(key: &RsaPublic) -> Result<Vec<u8>, KeyError> {
    if !nonzero(&key.n) || !nonzero(&key.e) {
        return Err(KeyError::Invalid("RSA public key field is zero"));
    }
    let mut body = der::unsigned_integer(&key.n).0.clone();
    body.extend_from_slice(&der::unsigned_integer(&key.e).0);
    Ok(der::wrap(&der::SEQUENCE, &body).0.clone())
}

// ---- reading -------------------------------------------------------------------------------------------------

/// Read a `SubjectPublicKeyInfo` (RFC 5280 Appendix A.1¶81): a SEQUENCE of an `AlgorithmIdentifier` (an OID and at
/// most one `parameters` element, Appendix A.1¶88) and a BIT STRING of whole octets, nothing after it.
///
/// # Errors
///
/// [`KeyError::Der`] for an encoding berkit refuses, [`KeyError::Invalid`] for another shape, a BIT STRING with
/// unused bits or without octets, [`KeyError::Unsupported`] for a constructed BIT STRING (BER only).
pub fn parse_der(data: &[u8], enc: Encoding) -> Result<PublicKeyInfo, KeyError> {
    let top = der::parse_exact(data, enc.mode())?;
    let kids = der::sequence(&top, "SubjectPublicKeyInfo is not a SEQUENCE")?;
    let [alg, bits] = kids.as_slice() else {
        return Err(KeyError::Invalid(
            "SubjectPublicKeyInfo needs an algorithm and a subjectPublicKey",
        ));
    };
    let alg_kids = der::sequence(alg, "algorithm is not a SEQUENCE")?;
    let (oid, parameters) = match alg_kids.as_slice() {
        [o] => (der::oid(o, "algorithm is not an OBJECT IDENTIFIER")?, None),
        [o, p] => (
            der::oid(o, "algorithm is not an OBJECT IDENTIFIER")?,
            Some(p.encoding().to_vec()),
        ),
        _ => {
            return Err(KeyError::Invalid(
                "AlgorithmIdentifier needs one or two fields",
            ));
        }
    };
    let key = der::whole_octets_bit_string(bits, "subjectPublicKey")?;
    Ok(PublicKeyInfo {
        algorithm_oid: oid.to_vec(),
        parameters,
        key_bits: key.to_vec(),
    })
}

/// Read a bare PKCS #1 `RSAPublicKey` (RFC 8017 A.1.1): two positive INTEGERs.
///
/// # Errors
///
/// [`KeyError::Invalid`] / [`KeyError::Der`] for malformed input, including a number that is zero or negative.
pub fn parse_rsa_public(data: &[u8], enc: Encoding) -> Result<RsaPublic, KeyError> {
    let top = der::parse_exact(data, enc.mode())?;
    let kids = der::sequence(&top, "RSAPublicKey is not a SEQUENCE")?;
    let [n, e] = kids.as_slice() else {
        return Err(KeyError::Invalid("RSAPublicKey needs two integers"));
    };
    let n = der::unsigned(n, "RSAPublicKey modulus is not a positive INTEGER")?;
    let e = der::unsigned(e, "RSAPublicKey exponent is not a positive INTEGER")?;
    if !nonzero(n) || !nonzero(e) {
        return Err(KeyError::Invalid("RSAPublicKey field is zero"));
    }
    Ok(RsaPublic {
        n: n.to_vec(),
        e: e.to_vec(),
    })
}

fn public_block(
    label: Label,
    data: &[u8],
    enc: Encoding,
) -> Result<Option<PublicKeyInfo>, KeyError> {
    Ok(match label {
        Label::PublicKey => Some(parse_der(data, enc)?),
        Label::RsaPublicKey => Some(PublicKeyInfo::from_rsa(&parse_rsa_public(data, enc)?)?),
        _ => None,
    })
}

/// The first public key of a PEM text; other blocks are skipped. A `PUBLIC KEY` block is a `SubjectPublicKeyInfo`
/// (RFC 7468 §13); an `RSA PUBLIC KEY` block is a bare `RSAPublicKey` and is returned as the `rsaEncryption`
/// `SubjectPublicKeyInfo` that holds it ([`PublicKeyInfo::from_rsa`]).
///
/// # Errors
///
/// [`KeyError::NoPublicKey`] if there is none, and whatever the loaders return.
pub fn parse_pem(text: &str, opts: Options) -> Result<PublicKeyInfo, KeyError> {
    for b in &read_blocks(text, opts)? {
        if let Some(k) = public_block(b.kind(), &b.data, opts.encoding)? {
            return Ok(k);
        }
    }
    Err(KeyError::NoPublicKey)
}

/// Every public key of a PEM text, in order, as [`parse_pem`].
///
/// # Errors
///
/// As [`parse_pem`].
pub fn parse_pem_all(text: &str, opts: Options) -> Result<Vec<PublicKeyInfo>, KeyError> {
    let mut keys = Vec::new();
    for b in &read_blocks(text, opts)? {
        if let Some(k) = public_block(b.kind(), &b.data, opts.encoding)? {
            keys.push(k);
        }
    }
    if keys.is_empty() {
        return Err(KeyError::NoPublicKey);
    }
    Ok(keys)
}

// ---- writing -------------------------------------------------------------------------------------------------

/// DER of a [`PublicKeyInfo`] (RFC 5280 Appendix A.1¶81).
///
/// # Errors
///
/// [`KeyError::Invalid`] if the algorithm is not a valid OID, the `parameters` are not one well formed element, or
/// the key bits are empty.
pub fn write_der(info: &PublicKeyInfo) -> Result<Vec<u8>, KeyError> {
    check_oid(&info.algorithm_oid, "algorithm is not an OBJECT IDENTIFIER")?;
    if info.key_bits.is_empty() {
        return Err(KeyError::Invalid("subjectPublicKey is empty"));
    }
    let mut alg = der::wrap(&der::OID, &info.algorithm_oid).0.clone();
    if let Some(p) = &info.parameters {
        berkit::tlv::Tlv::parse_exact(p, Mode::Der, &der::LIMITS)
            .map_err(|_| KeyError::Invalid("parameters is not one well formed element"))?;
        alg.extend_from_slice(p);
    }
    let mut bits = alloc::vec![0u8];
    bits.extend_from_slice(&info.key_bits);
    let mut body = der::wrap(&der::SEQUENCE, &alg).0.clone();
    body.extend_from_slice(&der::wrap(&der::BIT_STRING, &bits).0);
    Ok(der::wrap(&der::SEQUENCE, &body).0.clone())
}

/// DER of a bare `RSAPublicKey` (RFC 8017 A.1.1).
///
/// # Errors
///
/// [`KeyError::Invalid`] if a number is zero.
pub fn write_rsa_public(key: &RsaPublic) -> Result<Vec<u8>, KeyError> {
    rsa_public_der(key)
}

/// PEM text of [`write_der`], label `PUBLIC KEY` (RFC 7468 §13).
///
/// # Errors
///
/// As [`write_der`].
pub fn write_pem(info: &PublicKeyInfo) -> Result<String, KeyError> {
    Ok(pem::encode_labeled(Label::PublicKey, &write_der(info)?)?)
}

/// PEM text of [`write_rsa_public`], label `RSA PUBLIC KEY` (convention, see [`Label::RsaPublicKey`]).
///
/// # Errors
///
/// As [`write_rsa_public`].
pub fn write_rsa_public_pem(key: &RsaPublic) -> Result<String, KeyError> {
    Ok(pem::encode_labeled(
        Label::RsaPublicKey,
        &write_rsa_public(key)?,
    )?)
}
