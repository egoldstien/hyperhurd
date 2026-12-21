//! Failures of a certificate read or of an extension decode.
//!
//! Framing and content failures from berkit keep berkit's class and an offset. A field that is present but not
//! the field RFC 5280 names at that position is a [`Structure`]. Offsets count from the first octet of the slice
//! the failing function was given: the certificate for [`read`](crate::read), the extension value for a decoder.

use core::fmt;

use berkit::Error as BerError;

/// Why a certificate or an extension value was not returned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// berkit refused the encoding.
    Der(BerError),
    /// The fields are not the structure RFC 5280 lays out.
    Structure(Structure),
}

/// A structure whose tags or fields are not the profile's, at an offset.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Structure {
    /// Which structural rule failed.
    pub kind: StructureKind,
    /// Offset of the field that failed.
    pub offset: usize,
}

/// Structural mismatches this crate reports itself. Length and content failures stay in [`Error::Der`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum StructureKind {
    /// A tag where the profile requires a different one.
    UnexpectedTag,
    /// A required field is missing.
    MissingField,
    /// A component past the fields the type lists.
    ExtraField,
    /// `Version` is an integer other than `v1(0)`, `v2(1)` or `v3(2)`. RFC 5280 A.1 (`Version`).
    Version,
    /// A component equal to its default is encoded. X.690 11.5.
    DefaultEncoded,
    /// `issuer` is an empty name.
    EmptyIssuer,
    /// A relative distinguished name has no attributes (`SET SIZE (1..MAX)`).
    EmptyRelativeDistinguishedName,
    /// `extensions` is present and empty (`SIZE (1..MAX)`).
    EmptyExtensions,
    /// Two parsed extensions share an object identifier. RFC 5280 4.2 paragraph 2.
    DuplicateExtension,
    /// The two algorithm identifiers are not the same encoding.
    AlgorithmMismatch,
    /// A unique identifier or `extensions` appears in a version that forbids it. RFC 5280 A.1 (`TBSCertificate`).
    NotAllowedInVersion,
    /// Relative distinguished name attributes are not in ascending order. X.690 11.6.
    SetOfOrder,
    /// A time whose day does not exist in its month.
    NotACalendarDate,
    /// More extensions than [`Policy::max_extensions`](crate::Policy::max_extensions).
    TooManyExtensions,
    /// A `SEQUENCE SIZE (1..MAX)` with no element.
    EmptySequence,
    /// `keyUsage` with no bit set. RFC 5280 4.2.1.3 last paragraph.
    KeyUsageEmpty,
    /// `INTEGER (0..MAX)` holding a negative number, or a number this crate cannot hold.
    IntegerRange,
    /// `authorityCertIssuer` and `authorityCertSerialNumber` are not both present or both absent.
    AuthorityKeyIdentifierPairing,
    /// An `iPAddress` whose length is not the one the extension allows.
    IpAddressLength,
    /// An extension in which every optional component is absent but at least one is required.
    NothingPresent,
    /// A `GeneralName` choice with a tag outside the nine alternatives.
    UnknownGeneralName,
    /// A key accessor was called on a key of another algorithm (for example `rsa_public_key` on an EC key).
    WrongKeyAlgorithm,
    /// The `AlgorithmIdentifier` parameters are not the ones the algorithm's specification requires (RSA: `NULL`;
    /// `id-ecPublicKey`: a `namedCurve` object identifier).
    KeyParameters,
    /// The `subjectPublicKey` BIT STRING is empty or has unused bits, where the key encoding is whole octets.
    KeyBitString,
    /// The first octet of an elliptic curve point is not `02`, `03` or `04`. RFC 5480 2.2.
    PointFormat,
    /// An `INTEGER` that must be greater than zero (an RSA modulus or public exponent) is zero or negative.
    NotPositive,
    /// The key bits of an algorithm whose public key has one fixed length (Ed25519, X448, ML-DSA) are another length.
    KeyLength,
    /// The key bits of an HSS/LMS, XMSS or XMSS^MT public key are not the structure of RFC 8554 3.3 or RFC 8391 4.1.7: a
    /// number of levels, a type code or a length the specifications do not define.
    HashBasedKey,
    /// More than one of `onlyContainsUserCerts`, `onlyContainsCACerts` and `onlyContainsAttributeCerts` is
    /// `TRUE`. RFC 5280 A.2 (`IssuingDistributionPoint`).
    ConflictingScope,
    /// An `ENUMERATED` value the type does not list (for `CRLReason`, 7 and everything past 10). RFC 5280 A.2.
    EnumerationValue,
}

impl Error {
    pub(crate) const fn structure(kind: StructureKind, offset: usize) -> Self {
        Self::Structure(Structure { kind, offset })
    }

    /// A berkit error whose offset was counted from `base` rather than from the start of the slice.
    pub(crate) const fn at(err: BerError, base: usize) -> Self {
        Self::Der(BerError::new(err.class, base + err.offset))
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Der(err) => write!(f, "der: {err}"),
            Self::Structure(s) => write!(f, "{} at octet {}", s.kind, s.offset),
        }
    }
}

impl fmt::Display for StructureKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::UnexpectedTag => "unexpected tag",
            Self::MissingField => "missing field",
            Self::ExtraField => "extra field",
            Self::Version => "version is not 1, 2 or 3",
            Self::DefaultEncoded => "default component is encoded",
            Self::EmptyIssuer => "issuer is empty",
            Self::EmptyRelativeDistinguishedName => "relative distinguished name is empty",
            Self::EmptyExtensions => "extensions are empty",
            Self::DuplicateExtension => "duplicate extension",
            Self::AlgorithmMismatch => "signature algorithm identifiers differ",
            Self::NotAllowedInVersion => "field is not allowed in this version",
            Self::SetOfOrder => "set-of components are not in ascending order",
            Self::NotACalendarDate => "the day does not exist in the month",
            Self::TooManyExtensions => "too many extensions",
            Self::EmptySequence => "a sequence that needs an element is empty",
            Self::KeyUsageEmpty => "key usage has no bit set",
            Self::IntegerRange => "integer is outside 0..MAX or too large",
            Self::AuthorityKeyIdentifierPairing => {
                "authorityCertIssuer and authorityCertSerialNumber are not both present"
            }
            Self::IpAddressLength => "iPAddress has a length this extension does not allow",
            Self::NothingPresent => "no component is present",
            Self::UnknownGeneralName => "unknown GeneralName alternative",
            Self::WrongKeyAlgorithm => "the key is of another algorithm",
            Self::KeyParameters => "algorithm parameters are not the ones this key type requires",
            Self::KeyBitString => "the key bit string is empty or has unused bits",
            Self::PointFormat => "elliptic curve point does not start with 02, 03 or 04",
            Self::NotPositive => "integer is zero or negative",
            Self::KeyLength => "the key has a length the algorithm does not allow",
            Self::HashBasedKey => {
                "the hash-based signature public key is not a structure the specification defines"
            }
            Self::ConflictingScope => "more than one of the three only-contains flags is TRUE",
            Self::EnumerationValue => "enumerated value is not one the type lists",
        })
    }
}

impl core::error::Error for Error {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Der(err) => Some(err),
            Self::Structure(_) => None,
        }
    }
}

impl From<BerError> for Error {
    fn from(err: BerError) -> Self {
        Self::Der(err)
    }
}
