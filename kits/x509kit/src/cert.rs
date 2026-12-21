//! One DER `Certificate`, walked by tag. RFC 5280 4.1 and A.1.
//!
//! Optional fields are recognized by their context-specific tags, in the order X.690 8.9.2 requires:
//! `version [0]`, then the untagged fields, then `issuerUniqueID [1]`, `subjectUniqueID [2]` and
//! `extensions [3]`. An absent `version` is v1. Encoding that default is refused (X.690 11.5) unless the
//! [`Policy`] says otherwise. An encoded `critical` of FALSE is not a certificate error: that one extension is
//! left unparsed and the others are kept, because a default boolean is a defect of the extension rather than of
//! the certificate around it.

use berkit::Mode;
use berkit::tlv::Tlv;

use crate::der::{
    BIT_STRING, INTEGER, finished, inside, is_context, is_sequence, is_universal, kids, parent_end,
    parse_exact, pull, take, unexpected,
};
use crate::error::{Error, StructureKind};
use crate::ext::{Extensions, extensions_field};
use crate::name::{Name, name};
use crate::policy::Policy;
use crate::spki::{AlgorithmIdentifier, SubjectPublicKeyInfo, algorithm, spki};
use crate::time::{Time, Validity, time};

/// The certificate version. The encoded integer is one less: `v1(0)`, `v2(1)`, `v3(2)` (RFC 5280 A.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Version {
    /// The `version` field is absent (the default `v1`).
    V1,
    /// Encoded integer `1`.
    V2,
    /// Encoded integer `2`.
    V3,
    /// An encoded integer other than 0, 1, 2: only with [`Policy::accept_any_version`]. Holds the encoded
    /// integer. Treated like v3 for what may follow it (unique identifiers and extensions are allowed).
    Other(u64),
}

impl Version {
    /// `Some(1)`, `Some(2)` or `Some(3)` for the three defined versions, `None` for [`Version::Other`].
    #[must_use]
    pub const fn number(self) -> Option<u8> {
        match self {
            Self::V1 => Some(1),
            Self::V2 => Some(2),
            Self::V3 => Some(3),
            Self::Other(_) => None,
        }
    }

    const fn allows_unique_ids(self) -> bool {
        !matches!(self, Self::V1)
    }

    const fn allows_extensions(self) -> bool {
        matches!(self, Self::V3 | Self::Other(_))
    }
}

/// `TBSCertificate` fields. RFC 5280 4.1.2.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TbsCertificate<'a> {
    /// The version. Absent `version` is [`Version::V1`].
    pub version: Version,
    /// Contents of `serialNumber`, a minimal two's-complement integer (RFC 5280 4.1.2.2). Negative and zero
    /// values are returned as encoded.
    pub serial_number: &'a [u8],
    /// The `signature` algorithm identifier.
    pub signature: AlgorithmIdentifier<'a>,
    /// `issuer`. Non-empty.
    pub issuer: Name<'a>,
    /// `validity`.
    pub validity: Validity<'a>,
    /// `subject`. May be empty (RFC 5280 4.1.2.6).
    pub subject: Name<'a>,
    /// `subjectPublicKeyInfo`.
    pub spki: SubjectPublicKeyInfo<'a>,
    /// Encoding of `issuerUniqueID` when present.
    pub issuer_unique_id: Option<&'a [u8]>,
    /// Encoding of `subjectUniqueID` when present.
    pub subject_unique_id: Option<&'a [u8]>,
    /// `extensions`, or an empty list when `[3]` is absent.
    pub extensions: Extensions<'a>,
}

/// One `Certificate`. RFC 5280 4.1 and A.1.
///
/// Every slice is a subslice of the input passed to [`read`]. Nothing is re-encoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Certificate<'a> {
    /// Encoding of `tbsCertificate`: what the signature covers.
    pub tbs_certificate: &'a [u8],
    /// The outer `signatureAlgorithm`.
    pub signature_algorithm: AlgorithmIdentifier<'a>,
    /// The `signature` bit string: unused-bit count and data.
    pub signature_value: berkit::bitstring::BitString<'a>,
    /// Fields of `tbsCertificate`.
    pub tbs: TbsCertificate<'a>,
}

impl<'a> Certificate<'a> {
    /// `subjectPublicKeyInfo`: the raw DER in [`SubjectPublicKeyInfo::encoding`], the algorithm identifier, and
    /// the key bits.
    #[must_use]
    pub const fn spki(&self) -> SubjectPublicKeyInfo<'a> {
        self.tbs.spki
    }
}

/// Read one DER `Certificate` from `input` under [`Policy::STRICT`].
///
/// The input must be exactly one certificate: empty, truncated and trailing octets are errors, and so is a
/// length berkit's DER mode rejects (X.690 10.1). Indefinite length is one of those.
///
/// # Errors
///
/// See [`read_with`].
pub fn read(input: &[u8]) -> Result<Certificate<'_>, Error> {
    read_with(input, &Policy::STRICT)
}

/// Read one DER `Certificate` from `input` under `policy`.
///
/// # Errors
///
/// [`Error::Der`] when berkit rejects the encoding. [`Error::Structure`] when the fields are not a
/// certificate: a required field missing, a tag out of place, an encoded default version, an empty issuer, a
/// unique identifier or extensions in a version that forbids them, two extensions with the same object
/// identifier, attributes of a multi-valued name out of order, a day that does not exist, or signature algorithm
/// identifiers that differ.
///
/// A single extension that cannot be parsed does not fail the certificate. It is
/// [`Extension::Unparsed`](crate::Extension::Unparsed).
pub fn read_with<'a>(input: &'a [u8], policy: &Policy) -> Result<Certificate<'a>, Error> {
    let cert = parse_exact(input, &policy.limits)?;
    if !is_sequence(&cert) {
        return Err(unexpected(&cert));
    }
    let end = parent_end(&cert);
    let mut it = kids(&cert);
    let tbs = take(&mut it, end)?;
    let outer = take(&mut it, end)?;
    let signature = take(&mut it, end)?;
    finished(&mut it)?;
    let body = read_tbs(&tbs, policy)?;
    let signature_algorithm = algorithm(&outer)?;
    if body.signature.encoding != outer.encoding() {
        return Err(Error::structure(
            StructureKind::AlgorithmMismatch,
            outer.offset(),
        ));
    }
    if !is_universal(&signature, BIT_STRING, false) {
        return Err(unexpected(&signature));
    }
    let signature_value =
        berkit::bitstring::BitString::decode(signature.content(), Mode::Der, false)
            .map_err(|e| inside(e, &signature))?;
    Ok(Certificate {
        tbs_certificate: tbs.encoding(),
        signature_algorithm,
        signature_value,
        tbs: body,
    })
}

fn read_tbs<'a>(tbs: &Tlv<'a>, policy: &Policy) -> Result<TbsCertificate<'a>, Error> {
    if !is_sequence(tbs) {
        return Err(unexpected(tbs));
    }
    let end = parent_end(tbs);
    let mut it = kids(tbs);
    let first = take(&mut it, end)?;
    let (version, serial_tlv) = if is_context(&first, 0, true) {
        (version_field(&first, policy)?, take(&mut it, end)?)
    } else {
        (Version::V1, first)
    };
    let serial_number = serial_contents(&serial_tlv)?;
    let signature = algorithm(&take(&mut it, end)?)?;
    let issuer = name(&take(&mut it, end)?, true, policy)?;
    let validity = validity(&take(&mut it, end)?)?;
    let subject = name(&take(&mut it, end)?, false, policy)?;
    let spki = spki(&take(&mut it, end)?)?;
    let optional = tail(&mut it, version, policy)?;
    Ok(TbsCertificate {
        version,
        serial_number,
        signature,
        issuer,
        validity,
        subject,
        spki,
        issuer_unique_id: optional.issuer_unique_id,
        subject_unique_id: optional.subject_unique_id,
        extensions: optional.extensions,
    })
}

fn validity<'a>(field: &Tlv<'a>) -> Result<Validity<'a>, Error> {
    if !is_sequence(field) {
        return Err(unexpected(field));
    }
    let end = parent_end(field);
    let mut it = kids(field);
    let not_before: Time<'a> = time(&take(&mut it, end)?)?;
    let not_after: Time<'a> = time(&take(&mut it, end)?)?;
    finished(&mut it)?;
    Ok(Validity {
        not_before,
        not_after,
    })
}

struct OptionalFields<'a> {
    issuer_unique_id: Option<&'a [u8]>,
    subject_unique_id: Option<&'a [u8]>,
    extensions: Extensions<'a>,
}

/// `[1]`, `[2]` and `[3]` after the untagged fields, each optional, in that order. X.690 8.9.2, 8.9.3.
fn tail<'a>(
    it: &mut berkit::tlv::Children<'a>,
    version: Version,
    policy: &Policy,
) -> Result<OptionalFields<'a>, Error> {
    let mut out = OptionalFields {
        issuer_unique_id: None,
        subject_unique_id: None,
        extensions: Extensions::none(),
    };
    let mut stage = 0u8;
    while let Some(field) = pull(it)? {
        if is_context(&field, 1, false) && stage < 1 {
            unique_id(&field, version)?;
            out.issuer_unique_id = Some(field.encoding());
            stage = 1;
        } else if is_context(&field, 2, false) && stage < 2 {
            unique_id(&field, version)?;
            out.subject_unique_id = Some(field.encoding());
            stage = 2;
        } else if is_context(&field, 3, true) && stage < 3 {
            if !version.allows_extensions() {
                return Err(Error::structure(
                    StructureKind::NotAllowedInVersion,
                    field.offset(),
                ));
            }
            out.extensions = extensions_field(&field, policy)?;
            stage = 3;
        } else {
            return Err(unexpected(&field));
        }
    }
    Ok(out)
}

/// `UniqueIdentifier ::= BIT STRING`, implicitly tagged; it has no named bit list. Version 2 or 3 only.
fn unique_id(field: &Tlv<'_>, version: Version) -> Result<(), Error> {
    if !version.allows_unique_ids() {
        return Err(Error::structure(
            StructureKind::NotAllowedInVersion,
            field.offset(),
        ));
    }
    berkit::bitstring::BitString::decode(field.content(), Mode::Der, false)
        .map_err(|e| inside(e, field))?;
    Ok(())
}

/// `version [0] EXPLICIT Version`. The wrapper is constructed and holds the integer encoding (X.690 8.14.3).
/// An encoded `v1(0)` is the default and is refused (X.690 11.5) unless the policy accepts any version.
fn version_field(field: &Tlv<'_>, policy: &Policy) -> Result<Version, Error> {
    let mut it = kids(field);
    let inner = take(&mut it, parent_end(field))?;
    finished(&mut it)?;
    if !is_universal(&inner, INTEGER, false) {
        return Err(unexpected(&inner));
    }
    let value =
        berkit::integer::decode(inner.content(), Mode::Der).map_err(|e| inside(e, &inner))?;
    match value.to_u64() {
        Some(0) if policy.accept_any_version => Ok(Version::V1),
        Some(0) => Err(Error::structure(
            StructureKind::DefaultEncoded,
            field.offset(),
        )),
        Some(1) => Ok(Version::V2),
        Some(2) => Ok(Version::V3),
        Some(n) if policy.accept_any_version => Ok(Version::Other(n)),
        _ => Err(Error::structure(StructureKind::Version, inner.offset())),
    }
}

fn serial_contents<'a>(field: &Tlv<'a>) -> Result<&'a [u8], Error> {
    if !is_universal(field, INTEGER, false) {
        return Err(unexpected(field));
    }
    berkit::integer::decode(field.content(), Mode::Der).map_err(|e| inside(e, field))?;
    Ok(field.content())
}
