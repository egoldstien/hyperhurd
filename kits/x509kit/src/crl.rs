//! One DER `CertificateList` (a CRL), its extensions and its entry extensions. RFC 5280 5.1, 5.2, 5.3, A.1, A.2.
//!
//! [`read_crl`] mirrors [`read`](crate::read): the input must be exactly one `CertificateList`, every slice
//! returned is a subslice of it, nothing is re-encoded, and the default [`Policy`] is strict. The signed bytes are
//! [`CertificateList::tbs_cert_list`] and the signature is [`CertificateList::signature_value`]; this crate does not
//! check it.
//!
//! The revoked entries are validated once, while reading, and then iterated lazily ([`RevokedCertificates::iter`]):
//! an entry is parsed again only when the iterator reaches it, so a million-entry CRL costs one pass to read and no
//! memory. The work is bounded by the input: each entry is a fixed number of elements plus at most
//! [`MAX_ENTRY_EXTENSIONS`] extensions, and the pairwise duplicate check never runs over more than that.
//!
//! What this module decides and what it leaves to a validator:
//!
//! - Decided (a read error): `version`, when present, is `v2` (RFC 5280 5.1.2.1); `crlExtensions` and
//!   `crlEntryExtensions` appear only in a CRL that has a version (A.1 comments); the `signature` field and the
//!   outer `signatureAlgorithm` are the same encoding (5.1.1.2, 5.1.2.2); the issuer is non-empty (5.1.2.3);
//!   an empty `revokedCertificates` list is refused (5.1.2.6: it MUST be absent); `IssuingDistributionPoint` has at
//!   most one of its three only-contains flags `TRUE` (A.2); `CRLReason` is one of the values A.2 lists (7 is not
//!   one of them).
//! - Left out (a profile or validation check): whether `cRLNumber` is non-critical and present, whether
//!   `deltaCRLIndicator` and `issuingDistributionPoint` are critical, whether `nextUpdate` is present, that the
//!   time alternative is the profile's one ([`Time::uses_profile_alternative`]), that `removeFromCRL` is only in a
//!   delta CRL, that an `IssuingDistributionPoint` is not an empty sequence
//!   ([`IssuingDistributionPoint::is_empty_scope`]), and the CRL number length ([`CrlNumber::within_profile_length`]).
//!   The decoders return the `critical` flag with the value so a validator can apply those rules.
//!
//! The boolean components of `IssuingDistributionPoint` follow
//! [`Policy::accept_encoded_default_critical`]: an encoded `FALSE` (the default, X.690 11.5) is refused unless the
//! policy accepts it.

use berkit::Mode;
use berkit::bitstring::BitString;
use berkit::oid::ObjectIdentifier;
use berkit::tlv::Tlv;

use crate::cert::Version;
use crate::der::{
    BIT_STRING, GENERALIZED_TIME, INTEGER, LOOSE, OBJECT_IDENTIFIER, UTC_TIME, finished, inside,
    is_context, is_sequence, is_universal, kids, parent_end, parse, parse_exact, pull, take,
    unexpected,
};
use crate::error::{Error, StructureKind};
use crate::ext::{
    Extension, Extensions, ParsedExtension, extensions_field, extensions_sequence,
    extensions_unchecked,
};
use crate::extvals::{
    AuthorityInfoAccess, AuthorityKeyIdentifier, CrlDistributionPoints, DistributionPointName,
};
use crate::general_name::{GeneralNames, Place};
use crate::name::{Name, Rdn, name, rdn_body};
use crate::oids;
use crate::policy::Policy;
use crate::spki::{AlgorithmIdentifier, algorithm};
use crate::time::{Time, time};

/// `id-ce-cRLNumber`. RFC 5280 A.2.
pub const CRL_NUMBER: &[u64] = &[2, 5, 29, 20];
/// `id-ce-deltaCRLIndicator`. RFC 5280 A.2.
pub const DELTA_CRL_INDICATOR: &[u64] = &[2, 5, 29, 27];
/// `id-ce-issuingDistributionPoint`. RFC 5280 A.2.
pub const ISSUING_DISTRIBUTION_POINT: &[u64] = &[2, 5, 29, 28];
/// `id-ce-freshestCRL`. RFC 5280 A.2.
pub const FRESHEST_CRL: &[u64] = &[2, 5, 29, 46];
/// `id-ce-cRLReasons`, the `reasonCode` entry extension. RFC 5280 A.2.
pub const REASON_CODE: &[u64] = &[2, 5, 29, 21];
/// `id-ce-certificateIssuer`. RFC 5280 A.2.
pub const CERTIFICATE_ISSUER: &[u64] = &[2, 5, 29, 29];
/// `id-ce-holdInstructionCode`. RFC 5280 A.2.
pub const HOLD_INSTRUCTION_CODE: &[u64] = &[2, 5, 29, 23];
/// `id-ce-invalidityDate`. RFC 5280 A.2.
pub const INVALIDITY_DATE: &[u64] = &[2, 5, 29, 24];
/// `id-holdinstruction-none` (deprecated). RFC 5280 A.2.
pub const HOLD_INSTRUCTION_NONE: &[u64] = &[2, 2, 840, 10040, 2, 1];
/// `id-holdinstruction-callissuer`. RFC 5280 A.2.
pub const HOLD_INSTRUCTION_CALL_ISSUER: &[u64] = &[2, 2, 840, 10040, 2, 2];
/// `id-holdinstruction-reject`. RFC 5280 A.2.
pub const HOLD_INSTRUCTION_REJECT: &[u64] = &[2, 2, 840, 10040, 2, 3];

/// The most extensions one CRL entry may carry. The duplicate check compares each pair, and an entry repeats
/// for every revoked certificate, so the cost of reading a CRL is this squared times the entry count at worst.
/// The smaller of this and [`Policy::max_extensions`] applies.
pub const MAX_ENTRY_EXTENSIONS: usize = 32;

/// `ENUMERATED`: universal tag 10 (berkit `typed.rs`, `Prim::Enumerated`; X.680 could not be read here).
const ENUMERATED: u64 = 10;

/// The fields of `TBSCertList`. RFC 5280 5.1.2 and A.1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TbsCertList<'a> {
    /// The version: [`Version::V1`] when the field is absent, [`Version::V2`] for the encoded integer 1. Other
    /// values only with [`Policy::accept_any_version`] (encoded 0 is then `V1`, anything else [`Version::Other`]).
    pub version: Version,
    /// The `signature` algorithm identifier.
    pub signature: AlgorithmIdentifier<'a>,
    /// `issuer`. Non-empty.
    pub issuer: Name<'a>,
    /// `thisUpdate`.
    pub this_update: Time<'a>,
    /// `nextUpdate`, absent when the CRL does not give one.
    pub next_update: Option<Time<'a>>,
    /// `revokedCertificates`, empty when the field is absent.
    pub revoked: RevokedCertificates<'a>,
    /// `crlExtensions`, or an empty list when `[0]` is absent.
    pub extensions: Extensions<'a>,
}

/// One `CertificateList`. RFC 5280 5.1 and A.1.
///
/// Every slice is a subslice of the input passed to [`read_crl`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CertificateList<'a> {
    /// Encoding of `tbsCertList`: what the signature covers (RFC 5280 5.1.1.3).
    pub tbs_cert_list: &'a [u8],
    /// The outer `signatureAlgorithm`.
    pub signature_algorithm: AlgorithmIdentifier<'a>,
    /// The `signatureValue` bit string.
    pub signature_value: BitString<'a>,
    /// Fields of `tbsCertList`.
    pub tbs: TbsCertList<'a>,
}

impl<'a> CertificateList<'a> {
    /// The `cRLNumber` extension, if there is one.
    ///
    /// # Errors
    /// The extension is present and its value is not a `CRLNumber`.
    pub fn crl_number(&self, policy: &Policy) -> Result<Option<CrlNumber<'a>>, Error> {
        self.tbs.crl_number(policy)
    }
}

impl<'a> TbsCertList<'a> {
    /// The `cRLNumber` extension (RFC 5280 5.2.3), if there is one.
    ///
    /// # Errors
    /// The extension is present and its value is not a `CRLNumber`.
    pub fn crl_number(&self, policy: &Policy) -> Result<Option<CrlNumber<'a>>, Error> {
        locate(&self.extensions, CRL_NUMBER)?
            .map(|e| CrlNumber::decode(e.value, policy))
            .transpose()
    }

    /// The `deltaCRLIndicator` extension (RFC 5280 5.2.4): its presence says this is a delta CRL, and the number
    /// is the `BaseCRLNumber`.
    ///
    /// # Errors
    /// The extension is present and its value is not a `CRLNumber`.
    pub fn delta_crl_indicator(&self, policy: &Policy) -> Result<Option<CrlNumber<'a>>, Error> {
        locate(&self.extensions, DELTA_CRL_INDICATOR)?
            .map(|e| CrlNumber::decode(e.value, policy))
            .transpose()
    }

    /// The `issuingDistributionPoint` extension (RFC 5280 5.2.5), if there is one.
    ///
    /// # Errors
    /// The extension is present and malformed.
    pub fn issuing_distribution_point(
        &self,
        policy: &Policy,
    ) -> Result<Option<IssuingDistributionPoint<'a>>, Error> {
        locate(&self.extensions, ISSUING_DISTRIBUTION_POINT)?
            .map(|e| IssuingDistributionPoint::decode(e.value, policy))
            .transpose()
    }

    /// The `authorityKeyIdentifier` extension (RFC 5280 5.2.1, syntax of 4.2.1.1), if there is one.
    ///
    /// # Errors
    /// The extension is present and malformed.
    pub fn authority_key_identifier(
        &self,
        policy: &Policy,
    ) -> Result<Option<AuthorityKeyIdentifier<'a>>, Error> {
        locate(&self.extensions, oids::AUTHORITY_KEY_IDENTIFIER)?
            .map(|e| AuthorityKeyIdentifier::decode(e.value, policy))
            .transpose()
    }
}

/// Read one DER `CertificateList` from `input` under [`Policy::STRICT`].
///
/// The input must be exactly one CRL: empty, truncated and trailing octets are errors, and so is a length
/// berkit's DER mode rejects.
///
/// # Errors
///
/// See [`read_crl_with`].
pub fn read_crl(input: &[u8]) -> Result<CertificateList<'_>, Error> {
    read_crl_with(input, &Policy::STRICT)
}

/// Read one DER `CertificateList` from `input` under `policy`.
///
/// # Errors
///
/// [`Error::Der`] when berkit rejects the encoding. [`Error::Structure`] when the fields are not a CRL: a required
/// field missing, a tag out of place, a version other than v2, an empty issuer, extensions or entry extensions in
/// a CRL without a version, an empty revoked list, a duplicate extension, a day that does not exist, or signature
/// algorithm identifiers that differ.
///
/// A single extension that cannot be parsed does not fail the CRL: it is
/// [`Extension::Unparsed`]. A malformed extension *value* is found when it is decoded.
pub fn read_crl_with<'a>(input: &'a [u8], policy: &Policy) -> Result<CertificateList<'a>, Error> {
    let list = parse_exact(input, &policy.limits)?;
    if !is_sequence(&list) {
        return Err(unexpected(&list));
    }
    let end = parent_end(&list);
    let mut it = kids(&list);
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
    let signature_value = BitString::decode(signature.content(), Mode::Der, false)
        .map_err(|e| inside(e, &signature))?;
    Ok(CertificateList {
        tbs_cert_list: tbs.encoding(),
        signature_algorithm,
        signature_value,
        tbs: body,
    })
}

fn is_time(field: &Tlv<'_>) -> bool {
    is_universal(field, UTC_TIME, false) || is_universal(field, GENERALIZED_TIME, false)
}

fn read_tbs<'a>(tbs: &Tlv<'a>, policy: &Policy) -> Result<TbsCertList<'a>, Error> {
    if !is_sequence(tbs) {
        return Err(unexpected(tbs));
    }
    let end = parent_end(tbs);
    let mut it = kids(tbs);
    let mut cur = pull(&mut it)?;
    let mut version = Version::V1;
    if let Some(field) = cur.filter(|f| is_universal(f, INTEGER, false)) {
        version = version_field(&field, policy)?;
        cur = pull(&mut it)?;
    }
    let signature = algorithm(&cur.ok_or(Error::structure(StructureKind::MissingField, end))?)?;
    let issuer = name(&take(&mut it, end)?, true, policy)?;
    let this_update = time(&take(&mut it, end)?)?;
    cur = pull(&mut it)?;
    let mut next_update = None;
    if let Some(field) = cur.filter(is_time) {
        next_update = Some(time(&field)?);
        cur = pull(&mut it)?;
    }
    let mut revoked = RevokedCertificates::none(policy);
    if let Some(field) = cur.filter(is_sequence) {
        revoked = revoked_list(&field, version, policy)?;
        cur = pull(&mut it)?;
    }
    let mut extensions = Extensions::none();
    if let Some(field) = cur.filter(|f| is_context(f, 0, true)) {
        if version == Version::V1 {
            return Err(Error::structure(
                StructureKind::NotAllowedInVersion,
                field.offset(),
            ));
        }
        extensions = extensions_field(&field, policy)?;
        cur = pull(&mut it)?;
    }
    if let Some(extra) = cur {
        return Err(unexpected(&extra));
    }
    Ok(TbsCertList {
        version,
        signature,
        issuer,
        this_update,
        next_update,
        revoked,
        extensions,
    })
}

/// `Version OPTIONAL`, a plain `INTEGER`; present, it MUST be v2 (RFC 5280 5.1.2.1, A.1).
fn version_field(field: &Tlv<'_>, policy: &Policy) -> Result<Version, Error> {
    let value =
        berkit::integer::decode(field.content(), Mode::Der).map_err(|e| inside(e, field))?;
    match value.to_u64() {
        Some(1) => Ok(Version::V2),
        Some(0) if policy.accept_any_version => Ok(Version::V1),
        Some(n) if policy.accept_any_version => Ok(Version::Other(n)),
        _ => Err(Error::structure(StructureKind::Version, field.offset())),
    }
}

/// The `revokedCertificates` of a CRL: validated at read time, iterated lazily.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RevokedCertificates<'a> {
    content: &'a [u8],
    count: usize,
    policy: Policy,
}

impl<'a> RevokedCertificates<'a> {
    fn none(policy: &Policy) -> Self {
        Self {
            content: &[],
            count: 0,
            policy: *policy,
        }
    }

    /// The number of entries, counted while reading.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.count
    }

    /// True when the list is absent (the CRL revokes nothing).
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// The entries in the order encoded. Each is parsed when the iterator reaches it.
    #[must_use]
    pub const fn iter(&self) -> RevokedIter<'a> {
        RevokedIter {
            rest: self.content,
            policy: self.policy,
        }
    }
}

impl<'a> IntoIterator for &RevokedCertificates<'a> {
    type Item = RevokedCertificate<'a>;
    type IntoIter = RevokedIter<'a>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

/// Iterator of [`RevokedCertificate`]. The entries were validated when the CRL was read.
#[derive(Clone, Debug)]
pub struct RevokedIter<'a> {
    rest: &'a [u8],
    policy: Policy,
}

impl<'a> Iterator for RevokedIter<'a> {
    type Item = RevokedCertificate<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.rest.is_empty() {
            return None;
        }
        let (tlv, rest) = Tlv::parse(self.rest, Mode::Der, &LOOSE).ok()?;
        self.rest = rest;
        entry(&tlv, &self.policy).ok()
    }
}

fn revoked_list<'a>(
    field: &Tlv<'a>,
    version: Version,
    policy: &Policy,
) -> Result<RevokedCertificates<'a>, Error> {
    let mut count = 0usize;
    for child in kids(field) {
        let child = child?;
        let parsed = entry(&child, policy)?;
        if version == Version::V1 && !parsed.extensions.is_empty() {
            return Err(Error::structure(
                StructureKind::NotAllowedInVersion,
                child.offset(),
            ));
        }
        count += 1;
    }
    if count == 0 {
        // RFC 5280 5.1.2.6: when there are no revoked certificates the list MUST be absent.
        return Err(Error::structure(
            StructureKind::EmptySequence,
            field.offset(),
        ));
    }
    Ok(RevokedCertificates {
        content: field.content(),
        count,
        policy: *policy,
    })
}

/// The extension with these arcs. An extension of that identifier that could not be parsed at all (not one DER
/// value in its octet string, an encoded default `critical` under a strict policy) is an error, not an absent
/// extension: a CRL whose `issuingDistributionPoint` is garbage must not read as one that has none.
fn locate<'a>(exts: &Extensions<'a>, arcs: &[u64]) -> Result<Option<ParsedExtension<'a>>, Error> {
    for e in exts {
        match e {
            Extension::Parsed(p) if oids::is(&p.oid, arcs) => return Ok(Some(p)),
            Extension::Unparsed { encoding } if unparsed_is(encoding, arcs) => {
                return Err(Error::structure(StructureKind::UnexpectedTag, 0));
            }
            _ => {}
        }
    }
    Ok(None)
}

/// True when the `extnID` at the head of an unparsed extension has these arcs.
fn unparsed_is(encoding: &[u8], arcs: &[u64]) -> bool {
    let Ok((tlv, _)) = Tlv::parse(encoding, Mode::Der, &LOOSE) else {
        return false;
    };
    let Some(Ok(first)) = tlv.children().next() else {
        return false;
    };
    is_universal(&first, OBJECT_IDENTIFIER, false)
        && ObjectIdentifier::decode(first.content(), Mode::Der).is_ok_and(|id| oids::is(&id, arcs))
}

/// One entry of `revokedCertificates`. RFC 5280 5.1.2.6 and A.1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RevokedCertificate<'a> {
    /// Contents of `userCertificate`, a minimal two's-complement integer.
    pub serial_number: &'a [u8],
    /// `revocationDate`.
    pub revocation_date: Time<'a>,
    /// `crlEntryExtensions`, or an empty list when absent.
    pub extensions: Extensions<'a>,
}

fn entry<'a>(field: &Tlv<'a>, policy: &Policy) -> Result<RevokedCertificate<'a>, Error> {
    if !is_sequence(field) {
        return Err(unexpected(field));
    }
    let end = parent_end(field);
    let mut it = kids(field);
    let serial = take(&mut it, end)?;
    if !is_universal(&serial, INTEGER, false) {
        return Err(unexpected(&serial));
    }
    berkit::integer::decode(serial.content(), Mode::Der).map_err(|e| inside(e, &serial))?;
    let revocation_date = time(&take(&mut it, end)?)?;
    let extensions = match pull(&mut it)? {
        None => Extensions::none(),
        Some(seq) => {
            finished(&mut it)?;
            let mut bounded = *policy;
            bounded.max_extensions = bounded.max_extensions.min(MAX_ENTRY_EXTENSIONS);
            extensions_sequence(&seq, &bounded)?;
            extensions_unchecked(seq.content(), policy)
        }
    };
    Ok(RevokedCertificate {
        serial_number: serial.content(),
        revocation_date,
        extensions,
    })
}

impl<'a> RevokedCertificate<'a> {
    /// The `reasonCode` entry extension (RFC 5280 5.3.1), if there is one.
    ///
    /// # Errors
    /// The extension is present and is not a `CRLReason` this crate knows.
    pub fn reason_code(&self, policy: &Policy) -> Result<Option<CrlReason>, Error> {
        locate(&self.extensions, REASON_CODE)?
            .map(|e| CrlReason::decode(e.value, policy))
            .transpose()
    }

    /// The `invalidityDate` entry extension (RFC 5280 5.3.2), if there is one.
    ///
    /// # Errors
    /// The extension is present and is not a `GeneralizedTime` in the profile's form.
    pub fn invalidity_date(&self, policy: &Policy) -> Result<Option<Time<'a>>, Error> {
        locate(&self.extensions, INVALIDITY_DATE)?
            .map(|e| decode_invalidity_date(e.value, policy))
            .transpose()
    }

    /// The `certificateIssuer` entry extension (RFC 5280 5.3.3), if there is one.
    ///
    /// # Errors
    /// The extension is present and is not a non-empty `GeneralNames`.
    pub fn certificate_issuer(&self, policy: &Policy) -> Result<Option<GeneralNames<'a>>, Error> {
        locate(&self.extensions, CERTIFICATE_ISSUER)?
            .map(|e| GeneralNames::decode(e.value, policy))
            .transpose()
    }
}

/// `CRLNumber ::= INTEGER (0..MAX)` and `BaseCRLNumber`, the same type. RFC 5280 5.2.3, 5.2.4, A.2.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CrlNumber<'a> {
    magnitude: &'a [u8],
}

impl<'a> CrlNumber<'a> {
    /// Decode the value of `cRLNumber` or `deltaCRLIndicator`.
    ///
    /// # Errors
    /// Not a minimal `INTEGER`, or negative.
    pub fn decode(value: &'a [u8], policy: &Policy) -> Result<Self, Error> {
        let tlv = parse_exact(value, &policy.limits)?;
        if !is_universal(&tlv, INTEGER, false) {
            return Err(unexpected(&tlv));
        }
        let int = berkit::integer::decode(tlv.content(), Mode::Der).map_err(|e| inside(e, &tlv))?;
        let magnitude = int
            .unsigned_bytes()
            .ok_or(Error::structure(StructureKind::IntegerRange, tlv.offset()))?;
        Ok(Self { magnitude })
    }

    /// The value, big-endian, with no leading zero octet (zero is `[0]`).
    #[must_use]
    pub const fn magnitude(&self) -> &'a [u8] {
        self.magnitude
    }

    /// The value when it fits a `u64`.
    #[must_use]
    pub fn to_u64(&self) -> Option<u64> {
        if self.magnitude.len() > 8 {
            return None;
        }
        Some(
            self.magnitude
                .iter()
                .fold(0u64, |acc, &b| (acc << 8) | u64::from(b)),
        )
    }

    /// True when the value is at most 20 octets, the length RFC 5280 5.2.3 paragraph 4 says issuers MUST NOT
    /// exceed. The RFC does not say whether a leading zero octet counts; this counts the magnitude without it
    /// (unverified).
    #[must_use]
    pub const fn within_profile_length(&self) -> bool {
        self.magnitude.len() <= 20
    }
}

/// `IssuingDistributionPoint`. RFC 5280 5.2.5 and A.2.
// The four booleans are the four BOOLEAN components of the ASN.1 type, in its order.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IssuingDistributionPoint<'a> {
    /// `distributionPoint [0]`.
    pub distribution_point: Option<DistributionPointName<'a>>,
    /// `onlyContainsUserCerts [1]`, default `FALSE`.
    pub only_contains_user_certs: bool,
    /// `onlyContainsCACerts [2]`, default `FALSE`.
    pub only_contains_ca_certs: bool,
    /// `onlySomeReasons [3]`.
    pub only_some_reasons: Option<BitString<'a>>,
    /// `indirectCRL [4]`, default `FALSE`.
    pub indirect_crl: bool,
    /// `onlyContainsAttributeCerts [5]`, default `FALSE`.
    pub only_contains_attribute_certs: bool,
}

impl<'a> IssuingDistributionPoint<'a> {
    /// Decode the value of `issuingDistributionPoint`.
    ///
    /// # Errors
    /// The components are not in the module's order with the module's tags, a boolean is an encoded default (strict
    /// policy), or more than one of the user, CA and attribute flags is `TRUE` ([`StructureKind::ConflictingScope`]).
    pub fn decode(value: &'a [u8], policy: &Policy) -> Result<Self, Error> {
        let seq = parse_exact(value, &policy.limits)?;
        if !is_sequence(&seq) {
            return Err(unexpected(&seq));
        }
        let mut it = kids(&seq);
        let mut cur = pull(&mut it)?;
        let mut out = Self {
            distribution_point: None,
            only_contains_user_certs: false,
            only_contains_ca_certs: false,
            only_some_reasons: None,
            indirect_crl: false,
            only_contains_attribute_certs: false,
        };
        if let Some(field) = cur.filter(|f| is_context(f, 0, true)) {
            out.distribution_point = Some(distribution_point_name(&field, policy)?);
            cur = pull(&mut it)?;
        }
        out.only_contains_user_certs = flag(&mut cur, &mut it, 1, policy)?;
        out.only_contains_ca_certs = flag(&mut cur, &mut it, 2, policy)?;
        if let Some(field) = cur.filter(|f| is_context(f, 3, false)) {
            out.only_some_reasons = Some(
                BitString::decode(field.content(), Mode::Der, true)
                    .map_err(|e| inside(e, &field))?,
            );
            cur = pull(&mut it)?;
        }
        out.indirect_crl = flag(&mut cur, &mut it, 4, policy)?;
        out.only_contains_attribute_certs = flag(&mut cur, &mut it, 5, policy)?;
        if let Some(extra) = cur {
            return Err(unexpected(&extra));
        }
        let set = [
            out.only_contains_user_certs,
            out.only_contains_ca_certs,
            out.only_contains_attribute_certs,
        ];
        if set.iter().filter(|&&b| b).count() > 1 {
            return Err(Error::structure(
                StructureKind::ConflictingScope,
                seq.offset(),
            ));
        }
        Ok(out)
    }

    /// True when no component is present or set: the DER encoding is an empty sequence, which RFC 5280 5.2.5
    /// paragraph 9 says conforming issuers MUST NOT issue. It is still read.
    #[must_use]
    pub const fn is_empty_scope(&self) -> bool {
        self.distribution_point.is_none()
            && self.only_some_reasons.is_none()
            && !self.only_contains_user_certs
            && !self.only_contains_ca_certs
            && !self.indirect_crl
            && !self.only_contains_attribute_certs
    }
}

/// One `[n] BOOLEAN DEFAULT FALSE` (implicit): consumed when the next field carries that context tag.
fn flag<'a>(
    cur: &mut Option<Tlv<'a>>,
    it: &mut berkit::tlv::Children<'a>,
    number: u64,
    policy: &Policy,
) -> Result<bool, Error> {
    let Some(field) = cur.filter(|f| is_context(f, number, false)) else {
        return Ok(false);
    };
    let value =
        berkit::boolean::decode(field.content(), Mode::Der).map_err(|e| inside(e, &field))?;
    if !value && !policy.accept_encoded_default_critical {
        // X.690 11.5: the default is not encoded.
        return Err(Error::structure(
            StructureKind::DefaultEncoded,
            field.offset(),
        ));
    }
    *cur = pull(it)?;
    Ok(value)
}

/// `[0] DistributionPointName`: the explicit wrapper around the `CHOICE`, as in `DistributionPoint`.
fn distribution_point_name<'a>(
    field: &Tlv<'a>,
    policy: &Policy,
) -> Result<DistributionPointName<'a>, Error> {
    let mut inner = kids(field);
    let alt = take(&mut inner, parent_end(field))?;
    finished(&mut inner)?;
    if is_context(&alt, 0, true) {
        Ok(DistributionPointName::FullName(GeneralNames::from_content(
            &alt,
            Place::Name,
            policy,
        )?))
    } else if is_context(&alt, 1, true) {
        rdn_body(&alt, policy)?;
        Ok(DistributionPointName::NameRelativeToCrlIssuer(
            Rdn::from_content(alt.content()),
        ))
    } else {
        Err(unexpected(&alt))
    }
}

/// `CRLReason`. RFC 5280 5.3.1 and A.2.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CrlReason {
    /// `unspecified (0)`.
    Unspecified,
    /// `keyCompromise (1)`.
    KeyCompromise,
    /// `cACompromise (2)`.
    CaCompromise,
    /// `affiliationChanged (3)`.
    AffiliationChanged,
    /// `superseded (4)`.
    Superseded,
    /// `cessationOfOperation (5)`.
    CessationOfOperation,
    /// `certificateHold (6)`.
    CertificateHold,
    /// `removeFromCRL (8)`. Only in a delta CRL (5.3.1 paragraph 2); the reader does not check that.
    RemoveFromCrl,
    /// `privilegeWithdrawn (9)`.
    PrivilegeWithdrawn,
    /// `aACompromise (10)`.
    AaCompromise,
}

impl CrlReason {
    /// The reason for an enumeration value; `None` for 7 (not used) and anything past 10.
    #[must_use]
    pub const fn from_value(value: u64) -> Option<Self> {
        Some(match value {
            0 => Self::Unspecified,
            1 => Self::KeyCompromise,
            2 => Self::CaCompromise,
            3 => Self::AffiliationChanged,
            4 => Self::Superseded,
            5 => Self::CessationOfOperation,
            6 => Self::CertificateHold,
            8 => Self::RemoveFromCrl,
            9 => Self::PrivilegeWithdrawn,
            10 => Self::AaCompromise,
            _ => return None,
        })
    }

    /// The enumeration value.
    #[must_use]
    pub const fn value(self) -> u8 {
        match self {
            Self::Unspecified => 0,
            Self::KeyCompromise => 1,
            Self::CaCompromise => 2,
            Self::AffiliationChanged => 3,
            Self::Superseded => 4,
            Self::CessationOfOperation => 5,
            Self::CertificateHold => 6,
            Self::RemoveFromCrl => 8,
            Self::PrivilegeWithdrawn => 9,
            Self::AaCompromise => 10,
        }
    }

    /// The name RFC 5280 A.2 gives the value.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Unspecified => "unspecified",
            Self::KeyCompromise => "keyCompromise",
            Self::CaCompromise => "cACompromise",
            Self::AffiliationChanged => "affiliationChanged",
            Self::Superseded => "superseded",
            Self::CessationOfOperation => "cessationOfOperation",
            Self::CertificateHold => "certificateHold",
            Self::RemoveFromCrl => "removeFromCRL",
            Self::PrivilegeWithdrawn => "privilegeWithdrawn",
            Self::AaCompromise => "aACompromise",
        }
    }

    /// Decode the value of `reasonCode`.
    ///
    /// # Errors
    /// Not a minimal `ENUMERATED`, or a value A.2 does not list ([`StructureKind::EnumerationValue`]).
    pub fn decode(value: &[u8], policy: &Policy) -> Result<Self, Error> {
        let tlv = parse_exact(value, &policy.limits)?;
        if !is_universal(&tlv, ENUMERATED, false) {
            return Err(unexpected(&tlv));
        }
        let int = berkit::integer::decode(tlv.content(), Mode::Der).map_err(|e| inside(e, &tlv))?;
        int.to_u64()
            .and_then(Self::from_value)
            .ok_or(Error::structure(
                StructureKind::EnumerationValue,
                tlv.offset(),
            ))
    }
}

/// `InvalidityDate ::= GeneralizedTime`. RFC 5280 5.3.2 and A.2.
fn decode_invalidity_date<'a>(value: &'a [u8], policy: &Policy) -> Result<Time<'a>, Error> {
    let tlv = parse_exact(value, &policy.limits)?;
    if !is_universal(&tlv, GENERALIZED_TIME, false) {
        return Err(unexpected(&tlv));
    }
    time(&tlv)
}

/// `HoldInstructionCode ::= OBJECT IDENTIFIER`. RFC 5280 A.2.
fn decode_hold_instruction<'a>(
    value: &'a [u8],
    policy: &Policy,
) -> Result<ObjectIdentifier<'a>, Error> {
    let (tlv, rest) = parse(value, &policy.limits)?;
    if !rest.is_empty() {
        return Err(Error::structure(
            StructureKind::ExtraField,
            tlv.encoding().len(),
        ));
    }
    if !is_universal(&tlv, OBJECT_IDENTIFIER, false) {
        return Err(unexpected(&tlv));
    }
    ObjectIdentifier::decode(tlv.content(), Mode::Der).map_err(|e| inside(e, &tlv))
}

/// A CRL extension value read as its type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum CrlExtension<'a> {
    /// `authorityKeyIdentifier`.
    AuthorityKeyIdentifier(AuthorityKeyIdentifier<'a>),
    /// `issuerAltName`.
    IssuerAltName(GeneralNames<'a>),
    /// `cRLNumber`.
    CrlNumber(CrlNumber<'a>),
    /// `deltaCRLIndicator`: the `BaseCRLNumber`.
    DeltaCrlIndicator(CrlNumber<'a>),
    /// `issuingDistributionPoint`.
    IssuingDistributionPoint(IssuingDistributionPoint<'a>),
    /// `freshestCRL`: the syntax of `cRLDistributionPoints`.
    FreshestCrl(CrlDistributionPoints<'a>),
    /// `authorityInfoAccess`.
    AuthorityInfoAccess(AuthorityInfoAccess<'a>),
    /// Not decoded here: the value stays in [`ParsedExtension::value`].
    Raw,
}

impl<'a> CrlExtension<'a> {
    /// Decode the value of a `crlExtensions` member by its object identifier.
    ///
    /// # Errors
    /// The value is not the type the identifier names. Whether the extension may be critical is not checked.
    pub fn decode(ext: &ParsedExtension<'a>, policy: &Policy) -> Result<Self, Error> {
        let v = ext.value;
        let is = |arcs: &[u64]| oids::is(&ext.oid, arcs);
        Ok(if is(oids::AUTHORITY_KEY_IDENTIFIER) {
            Self::AuthorityKeyIdentifier(AuthorityKeyIdentifier::decode(v, policy)?)
        } else if is(oids::ISSUER_ALT_NAME) {
            Self::IssuerAltName(GeneralNames::decode(v, policy)?)
        } else if is(CRL_NUMBER) {
            Self::CrlNumber(CrlNumber::decode(v, policy)?)
        } else if is(DELTA_CRL_INDICATOR) {
            Self::DeltaCrlIndicator(CrlNumber::decode(v, policy)?)
        } else if is(ISSUING_DISTRIBUTION_POINT) {
            Self::IssuingDistributionPoint(IssuingDistributionPoint::decode(v, policy)?)
        } else if is(FRESHEST_CRL) {
            Self::FreshestCrl(CrlDistributionPoints::decode(v, policy)?)
        } else if is(oids::AUTHORITY_INFO_ACCESS) {
            Self::AuthorityInfoAccess(AuthorityInfoAccess::decode(v, policy)?)
        } else {
            Self::Raw
        })
    }
}

/// A CRL entry extension value read as its type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum CrlEntryExtension<'a> {
    /// `reasonCode`.
    ReasonCode(CrlReason),
    /// `invalidityDate`.
    InvalidityDate(Time<'a>),
    /// `certificateIssuer`.
    CertificateIssuer(GeneralNames<'a>),
    /// `holdInstructionCode`.
    HoldInstructionCode(ObjectIdentifier<'a>),
    /// Not decoded here.
    Raw,
}

impl<'a> CrlEntryExtension<'a> {
    /// Decode the value of a `crlEntryExtensions` member by its object identifier.
    ///
    /// # Errors
    /// The value is not the type the identifier names.
    pub fn decode(ext: &ParsedExtension<'a>, policy: &Policy) -> Result<Self, Error> {
        let v = ext.value;
        let is = |arcs: &[u64]| oids::is(&ext.oid, arcs);
        Ok(if is(REASON_CODE) {
            Self::ReasonCode(CrlReason::decode(v, policy)?)
        } else if is(INVALIDITY_DATE) {
            Self::InvalidityDate(decode_invalidity_date(v, policy)?)
        } else if is(CERTIFICATE_ISSUER) {
            Self::CertificateIssuer(GeneralNames::decode(v, policy)?)
        } else if is(HOLD_INSTRUCTION_CODE) {
            Self::HoldInstructionCode(decode_hold_instruction(v, policy)?)
        } else {
            Self::Raw
        })
    }
}
