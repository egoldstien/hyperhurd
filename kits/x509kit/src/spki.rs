//! `AlgorithmIdentifier` and `SubjectPublicKeyInfo`. RFC 5280 A.1.

use berkit::Mode;
use berkit::bitstring::BitString;
use berkit::oid::ObjectIdentifier;
use berkit::tlv::Tlv;

use crate::der::parse_exact;
use crate::der::{
    BIT_STRING, OBJECT_IDENTIFIER, finished, inside, is_sequence, is_universal, kids, pull, take,
    unexpected,
};
use crate::error::Error;
use crate::oids;
use crate::policy::Policy;

/// `AlgorithmIdentifier`: an object identifier and one optional parameter element.
/// RFC 5280 A.1 (`AlgorithmIdentifier`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AlgorithmIdentifier<'a> {
    /// `algorithm`.
    pub oid: ObjectIdentifier<'a>,
    /// The complete encoding of `parameters` (identifier, length and contents), `None` when absent. A `NULL`
    /// is `Some(&[5, 0])`: absent and `NULL` are different encodings and the algorithm's own RFC says which
    /// one it uses.
    pub parameters: Option<&'a [u8]>,
    /// The complete encoding of the `AlgorithmIdentifier`.
    pub encoding: &'a [u8],
}

impl AlgorithmIdentifier<'_> {
    /// The registered name of the algorithm when it is in this crate's table ([`oids::name`]).
    #[must_use]
    pub fn name(&self) -> Option<&'static str> {
        oids::name(&self.oid)
    }
}

pub(crate) fn algorithm<'a>(field: &Tlv<'a>) -> Result<AlgorithmIdentifier<'a>, Error> {
    if !is_sequence(field) {
        return Err(unexpected(field));
    }
    let mut it = kids(field);
    let end = field.offset() + field.encoding().len();
    let oid = take(&mut it, end)?;
    if !is_universal(&oid, OBJECT_IDENTIFIER, false) {
        return Err(unexpected(&oid));
    }
    let decoded =
        ObjectIdentifier::decode(oid.content(), Mode::Der).map_err(|e| inside(e, &oid))?;
    let parameters = pull(&mut it)?;
    if parameters.is_some() {
        finished(&mut it)?;
    }
    Ok(AlgorithmIdentifier {
        oid: decoded,
        parameters: parameters.map(|p| p.encoding()),
        encoding: field.encoding(),
    })
}

/// `SubjectPublicKeyInfo`. RFC 5280 A.1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SubjectPublicKeyInfo<'a> {
    /// The complete DER encoding, a subslice of the input: what a key identifier or a pin hashes.
    pub encoding: &'a [u8],
    /// `algorithm`.
    pub algorithm: AlgorithmIdentifier<'a>,
    /// `subjectPublicKey`: the bit string, with its unused-bit count.
    pub public_key: BitString<'a>,
}

/// What the algorithm object identifier says the key is, for the algorithms in [`oids`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyKind<'a> {
    /// `rsaEncryption`. Inside the bit string is an `RSAPublicKey`, not decoded here.
    Rsa,
    /// `id-ecPublicKey`. `curve` is the `namedCurve` object identifier when the parameters are one.
    Ec {
        /// The curve, when the parameters are an object identifier.
        curve: Option<ObjectIdentifier<'a>>,
    },
    /// `id-Ed25519`.
    Ed25519,
    /// `id-Ed448`.
    Ed448,
    /// `id-X25519`.
    X25519,
    /// `id-X448`.
    X448,
    /// An algorithm this crate does not classify.
    Other,
}

impl<'a> SubjectPublicKeyInfo<'a> {
    /// Read a stand-alone DER `SubjectPublicKeyInfo`, the content of a `PUBLIC KEY` PEM block (RFC 7468 13),
    /// under [`Policy::STRICT`]: exactly one element, so empty input, truncation and trailing octets are errors.
    /// RFC 5280 4.1.2.7 and A.1 (`SubjectPublicKeyInfo`). Offsets in an error count from the first octet of
    /// `encoding`. The key bits are not decoded: see
    /// [`rsa_public_key`](Self::rsa_public_key) and [`ec_public_key`](Self::ec_public_key).
    ///
    /// # Errors
    ///
    /// [`Error::Der`] for an encoding berkit refuses (DER only), [`Error::Structure`] when the elements are not
    /// an `AlgorithmIdentifier` and a `BIT STRING`.
    pub fn decode(encoding: &'a [u8]) -> Result<Self, Error> {
        Self::decode_with(encoding, &Policy::STRICT)
    }

    /// [`decode`](Self::decode) with the limits of `policy`. None of the three deviation flags concerns this
    /// structure.
    ///
    /// # Errors
    ///
    /// As [`decode`](Self::decode).
    pub fn decode_with(encoding: &'a [u8], policy: &Policy) -> Result<Self, Error> {
        spki(&parse_exact(encoding, &policy.limits)?)
    }

    /// Classify the key by its algorithm object identifier.
    #[must_use]
    pub fn kind(&self) -> KeyKind<'a> {
        let oid = &self.algorithm.oid;
        if oids::is(oid, oids::RSA_ENCRYPTION) {
            KeyKind::Rsa
        } else if oids::is(oid, oids::ID_EC_PUBLIC_KEY) {
            let curve = self.algorithm.parameters.and_then(|p| {
                let (t, rest) = Tlv::parse(p, Mode::Der, &crate::der::LOOSE).ok()?;
                if !rest.is_empty() || !is_universal(&t, OBJECT_IDENTIFIER, false) {
                    return None;
                }
                ObjectIdentifier::decode(t.content(), Mode::Der).ok()
            });
            KeyKind::Ec { curve }
        } else if oids::is(oid, oids::ID_ED25519) {
            KeyKind::Ed25519
        } else if oids::is(oid, oids::ID_ED448) {
            KeyKind::Ed448
        } else if oids::is(oid, oids::ID_X25519) {
            KeyKind::X25519
        } else if oids::is(oid, oids::ID_X448) {
            KeyKind::X448
        } else {
            KeyKind::Other
        }
    }
}

pub(crate) fn spki<'a>(field: &Tlv<'a>) -> Result<SubjectPublicKeyInfo<'a>, Error> {
    if !is_sequence(field) {
        return Err(unexpected(field));
    }
    let mut it = kids(field);
    let end = field.offset() + field.encoding().len();
    let alg = algorithm(&take(&mut it, end)?)?;
    let key = take(&mut it, end)?;
    finished(&mut it)?;
    if !is_universal(&key, BIT_STRING, false) {
        return Err(unexpected(&key));
    }
    let public_key =
        BitString::decode(key.content(), Mode::Der, false).map_err(|e| inside(e, &key))?;
    Ok(SubjectPublicKeyInfo {
        encoding: field.encoding(),
        algorithm: alg,
        public_key,
    })
}
