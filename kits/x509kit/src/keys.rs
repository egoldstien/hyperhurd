//! Typed public keys read out of a [`SubjectPublicKeyInfo`]: RSA (`RSAPublicKey`) and elliptic curve (`ECPoint`
//! with its `namedCurve`). Structure only: nothing here checks that a modulus is a product of primes, that an
//! exponent is odd, or that a point lies on its curve; the caller who is about to compute with the key does that.
//!
//! Every value borrows from the input. Offsets in an error count from the first octet of
//! [`SubjectPublicKeyInfo::encoding`].

use berkit::Mode;
use berkit::oid::ObjectIdentifier;

use crate::der::{
    INTEGER, LOOSE, OBJECT_IDENTIFIER, finished, inside, is_sequence, is_universal, kids,
    parent_end, parse_exact, take, unexpected,
};
use crate::error::{Error, StructureKind};
use crate::oids;
use crate::spki::SubjectPublicKeyInfo;

/// An RSA public key: the two `INTEGER`s of `RSAPublicKey`. RFC 8017 A.1.1, RFC 3279 2.3.1.
///
/// Both fields are the minimal two's-complement contents octets as encoded, so a modulus whose top bit is set
/// starts with a `00` pad octet; [`modulus_magnitude`](Self::modulus_magnitude) and
/// [`exponent_magnitude`](Self::exponent_magnitude) drop it. Both are greater than zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RsaPublicKey<'a> {
    /// The contents of `modulus` (n).
    pub modulus: &'a [u8],
    /// The contents of `publicExponent` (e).
    pub exponent: &'a [u8],
}

impl<'a> RsaPublicKey<'a> {
    /// The modulus as a big-endian magnitude, without the sign pad octet.
    #[must_use]
    pub fn modulus_magnitude(&self) -> &'a [u8] {
        magnitude(self.modulus)
    }

    /// The public exponent as a big-endian magnitude, without the sign pad octet.
    #[must_use]
    pub fn exponent_magnitude(&self) -> &'a [u8] {
        magnitude(self.exponent)
    }
}

fn magnitude(contents: &[u8]) -> &[u8] {
    match contents {
        [0, rest @ ..] if !rest.is_empty() => rest,
        _ => contents,
    }
}

/// A named curve of RFC 5480 2.1.1.1 that [`oids`] has an entry for, or any other object identifier, kept as it
/// was read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Curve<'a> {
    /// `secp256r1` (NIST P-256).
    Secp256r1,
    /// `secp384r1` (NIST P-384).
    Secp384r1,
    /// `secp521r1` (NIST P-521).
    Secp521r1,
    /// `secp192r1` (NIST P-192).
    Secp192r1,
    /// `secp224r1` (NIST P-224).
    Secp224r1,
    /// `sect163k1`.
    Sect163k1,
    /// `sect163r2`.
    Sect163r2,
    /// `sect233k1`.
    Sect233k1,
    /// `sect233r1`.
    Sect233r1,
    /// `sect283k1`.
    Sect283k1,
    /// `sect283r1`.
    Sect283r1,
    /// `sect409k1`.
    Sect409k1,
    /// `sect409r1`.
    Sect409r1,
    /// `sect571k1`.
    Sect571k1,
    /// `sect571r1`.
    Sect571r1,
    /// An object identifier this crate has no name for.
    Unknown(ObjectIdentifier<'a>),
}

impl<'a> Curve<'a> {
    /// The curve `oid` names, or [`Curve::Unknown`] holding it.
    #[must_use]
    pub fn from_oid(oid: ObjectIdentifier<'a>) -> Self {
        if oids::is(&oid, oids::SECP256R1) {
            Self::Secp256r1
        } else if oids::is(&oid, oids::SECP384R1) {
            Self::Secp384r1
        } else if oids::is(&oid, oids::SECP521R1) {
            Self::Secp521r1
        } else if let Some(curve) = crate::algorithms_more::named_curve(&oid) {
            curve
        } else {
            Self::Unknown(oid)
        }
    }

    /// The registered name, `None` for [`Curve::Unknown`].
    #[must_use]
    pub const fn name(&self) -> Option<&'static str> {
        match self {
            Self::Secp256r1 => Some("secp256r1"),
            Self::Secp384r1 => Some("secp384r1"),
            Self::Secp521r1 => Some("secp521r1"),
            Self::Unknown(_) => None,
            other => crate::algorithms_more::curve_name(other),
        }
    }
}

/// The form of an elliptic curve point, from its first octet. RFC 5480 2.2: `04` is uncompressed, `02` and `03`
/// are compressed, and the key must be rejected for any other first octet (so the hybrid forms `06` and `07`,
/// which RFC 5480 2.2 says MUST NOT be used, never appear here).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PointForm {
    /// First octet `04`.
    Uncompressed,
    /// First octet `02` or `03`.
    Compressed,
}

/// An elliptic curve public key: the curve and the `ECPoint` octets. RFC 5480 2.1.1, 2.2.
///
/// The point is not validated: its length, the field elements and membership on the curve are the caller's to
/// check against the curve.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EcPublicKey<'a> {
    /// The `namedCurve` of the algorithm parameters.
    pub curve: Curve<'a>,
    /// The `ECPoint` octets, first octet (the form marker) included.
    pub point: &'a [u8],
    /// What the first octet says.
    pub form: PointForm,
}

/// The offset of `inner` in `outer`, 0 when it is not inside.
pub(crate) fn offset_in(outer: &[u8], inner: &[u8]) -> usize {
    inner
        .as_ptr()
        .addr()
        .checked_sub(outer.as_ptr().addr())
        .filter(|&o| o <= outer.len())
        .unwrap_or(0)
}

pub(crate) fn rebase(err: Error, base: usize) -> Error {
    match err {
        Error::Der(e) => Error::at(e, base),
        Error::Structure(mut s) => {
            s.offset += base;
            Error::Structure(s)
        }
    }
}

impl<'a> SubjectPublicKeyInfo<'a> {
    /// The key bits as whole octets, with their offset in the encoding.
    pub(crate) fn key_octets(&self) -> Result<(&'a [u8], usize), Error> {
        let at = offset_in(self.encoding, self.public_key.data());
        if self.public_key.unused_bits() != 0 || self.public_key.is_empty() {
            return Err(Error::structure(StructureKind::KeyBitString, at));
        }
        Ok((self.public_key.data(), at))
    }

    /// The `RSAPublicKey` of an `rsaEncryption` key. RFC 8017 A.1.1, RFC 3279 2.3.1.
    ///
    /// Strict: the algorithm parameters are `NULL` (RFC 3279 2.3.1 says MUST, RFC 8017 A.1 says SHALL; an absent
    /// parameter is refused, because the RFCs read give no other form); the key bits are whole octets holding
    /// exactly one DER `SEQUENCE` of two `INTEGER`s in minimal form (X.690 8.3.2, unverified here, enforced by
    /// berkit); and each integer is greater than zero (this crate's rule: the RFCs read name `n` and `e` and do
    /// not state the sign).
    ///
    /// # Errors
    ///
    /// [`StructureKind::WrongKeyAlgorithm`] for another algorithm, [`StructureKind::KeyParameters`] for
    /// parameters other than `NULL`, [`StructureKind::KeyBitString`], [`StructureKind::NotPositive`], and the
    /// structure and DER errors of the walk.
    pub fn rsa_public_key(&self) -> Result<RsaPublicKey<'a>, Error> {
        let alg = self.algorithm;
        let alg_at = offset_in(self.encoding, alg.encoding);
        if !oids::is(&alg.oid, oids::RSA_ENCRYPTION) {
            return Err(Error::structure(StructureKind::WrongKeyAlgorithm, alg_at));
        }
        if alg.parameters != Some(&[0x05, 0x00][..]) {
            let at = alg
                .parameters
                .map_or(alg_at + alg.encoding.len(), |p| offset_in(self.encoding, p));
            return Err(Error::structure(StructureKind::KeyParameters, at));
        }
        self.rsa_key_bits()
    }

    /// The `RSAPublicKey` in the key bits, whatever the algorithm identifier says (shared with RSASSA-PSS keys).
    pub(crate) fn rsa_key_bits(&self) -> Result<RsaPublicKey<'a>, Error> {
        let (data, base) = self.key_octets()?;
        let key = parse_exact(data, &LOOSE).map_err(|e| rebase(e, base))?;
        if !is_sequence(&key) {
            return Err(rebase(unexpected(&key), base));
        }
        let mut it = kids(&key);
        let end = parent_end(&key);
        let n = take(&mut it, end).map_err(|e| rebase(e, base))?;
        let e = take(&mut it, end).map_err(|e| rebase(e, base))?;
        finished(&mut it).map_err(|e| rebase(e, base))?;
        Ok(RsaPublicKey {
            modulus: positive(&n).map_err(|e| rebase(e, base))?,
            exponent: positive(&e).map_err(|e| rebase(e, base))?,
        })
    }

    /// The curve and point of an `id-ecPublicKey` key. RFC 5480 2.1.1 and 2.2.
    ///
    /// The parameters must be present and be a `namedCurve` object identifier (RFC 5480 2.1.1: MUST always be
    /// present; `implicitCurve` and `specifiedCurve` MUST NOT be used). An object identifier with no name here
    /// is returned as [`Curve::Unknown`]. The key bits are whole octets and the first one is `02`, `03` or `04`
    /// (RFC 5480 2.2). The point is not validated.
    ///
    /// # Errors
    ///
    /// [`StructureKind::WrongKeyAlgorithm`], [`StructureKind::KeyParameters`] (absent, `NULL`, a
    /// `SEQUENCE`, anything but an object identifier), [`StructureKind::KeyBitString`],
    /// [`StructureKind::PointFormat`].
    pub fn ec_public_key(&self) -> Result<EcPublicKey<'a>, Error> {
        let alg = self.algorithm;
        let alg_at = offset_in(self.encoding, alg.encoding);
        if !oids::is(&alg.oid, oids::ID_EC_PUBLIC_KEY) {
            return Err(Error::structure(StructureKind::WrongKeyAlgorithm, alg_at));
        }
        let bad = |at| Error::structure(StructureKind::KeyParameters, at);
        let Some(params) = alg.parameters else {
            return Err(bad(alg_at + alg.encoding.len()));
        };
        let params_at = offset_in(self.encoding, params);
        let element = parse_exact(params, &LOOSE).map_err(|_| bad(params_at))?;
        if !is_universal(&element, OBJECT_IDENTIFIER, false) {
            return Err(bad(params_at));
        }
        let oid = ObjectIdentifier::decode(element.content(), Mode::Der)
            .map_err(|e| Error::at(e, params_at + element.header().len()))?;
        let (point, base) = self.key_octets()?;
        let form = match point.first() {
            Some(0x04) => PointForm::Uncompressed,
            Some(0x02 | 0x03) => PointForm::Compressed,
            _ => return Err(Error::structure(StructureKind::PointFormat, base)),
        };
        Ok(EcPublicKey {
            curve: Curve::from_oid(oid),
            point,
            form,
        })
    }
}

/// The contents of an `INTEGER` that is greater than zero.
pub(crate) fn positive<'a>(field: &berkit::tlv::Tlv<'a>) -> Result<&'a [u8], Error> {
    if !is_universal(field, INTEGER, false) {
        return Err(unexpected(field));
    }
    let value =
        berkit::integer::decode(field.content(), Mode::Der).map_err(|e| inside(e, field))?;
    if value.is_negative() || value.is_zero() {
        return Err(Error::structure(StructureKind::NotPositive, field.offset()));
    }
    Ok(field.content())
}
