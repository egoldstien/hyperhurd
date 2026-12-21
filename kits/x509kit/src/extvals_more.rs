//! More typed extension values and name forms: policyMappings, policyConstraints, inhibitAnyPolicy,
//! privateKeyUsagePeriod, subjectDirectoryAttributes, noRevAvail, the two policy qualifiers, and the
//! `SmtpUTF8Mailbox` name form. RFC 5280 4.2.1.4, 4.2.1.5, 4.2.1.8, 4.2.1.11, 4.2.1.14 and A.2; RFC 6818 3;
//! RFC 9549 2; RFC 9598 3; RFC 9608 2; RFC 9925 3.1 (`docs/sources.md` has the cite lines).
//!
//! The decoders follow `extvals`: borrowing, strict DER under a [`Policy`], optional components in the module's
//! order, `DEFAULT`-free, lists non-empty where the module says `SIZE (1..MAX)`, and no judgement of what a value
//! means to a path. subjectInfoAccess and freshestCRL need no type here: they are the types of `extvals`
//! ([`AuthorityInfoAccess`](crate::extvals::AuthorityInfoAccess) and
//! [`CrlDistributionPoints`](crate::extvals::CrlDistributionPoints)).

// ASN.1 type names (UTF8String, BMPString, ...) are prose here, not code items.
#![allow(clippy::doc_markdown)]

use berkit::oid::ObjectIdentifier;
use berkit::time::parse_rfc5280_generalized_time;
use berkit::tlv::Tlv;
use berkit::{Error as BerError, ErrorClass, Mode};

use crate::der::{
    INTEGER, LOOSE, OBJECT_IDENTIFIER, SET_OF, finished, inside, is_context, is_sequence,
    is_universal, kids, parent_end, parse_exact, pull, take, unexpected, unsigned,
};
use crate::error::{Error, StructureKind};
use crate::extvals::PolicyQualifierInfo;
use crate::general_name::GeneralName;
use crate::name::{Attribute, setof_greater};
use crate::policy::Policy;
use crate::spki::AlgorithmIdentifier;
use crate::time::{Time, TimeKind, days_from_civil};
use crate::{ParsedExtension, oids};

const NULL: u64 = 5;
const UTF8_STRING: u64 = 12;
const IA5_STRING: u64 = 22;
const VISIBLE_STRING: u64 = 26;
const BMP_STRING: u64 = 30;

fn sequence<'a>(value: &'a [u8], policy: &Policy) -> Result<Tlv<'a>, Error> {
    let tlv = parse_exact(value, &policy.limits)?;
    if is_sequence(&tlv) {
        Ok(tlv)
    } else {
        Err(unexpected(&tlv))
    }
}

fn oid_of<'a>(field: &Tlv<'a>) -> Result<ObjectIdentifier<'a>, Error> {
    if !is_universal(field, OBJECT_IDENTIFIER, false) {
        return Err(unexpected(field));
    }
    ObjectIdentifier::decode(field.content(), Mode::Der).map_err(|e| inside(e, field))
}

/// An implicitly tagged `INTEGER (0..MAX)`.
fn implicit_unsigned(field: &Tlv<'_>) -> Result<u64, Error> {
    let value =
        berkit::integer::decode(field.content(), Mode::Der).map_err(|e| inside(e, field))?;
    value.to_u64().ok_or(Error::structure(
        StructureKind::IntegerRange,
        field.offset(),
    ))
}

fn bad_contents(field: &Tlv<'_>) -> Error {
    Error::Der(BerError::new(
        ErrorClass::BadContents,
        field.offset() + field.header().len(),
    ))
}

/// An iterator over validated elements, each parsed again by `parse` on the way out.
#[derive(Clone, Debug)]
pub struct Entries<'a, T> {
    rest: &'a [u8],
    parse: fn(&Tlv<'a>) -> Option<T>,
}

impl<T> Iterator for Entries<'_, T> {
    type Item = T;

    fn next(&mut self) -> Option<T> {
        if self.rest.is_empty() {
            return None;
        }
        let (tlv, rest) = Tlv::parse(self.rest, Mode::Der, &LOOSE).ok()?;
        self.rest = rest;
        (self.parse)(&tlv)
    }
}

/// A `SEQUENCE SIZE (1..MAX) OF` whose every element satisfies `check`; the sequence's contents.
fn non_empty<'a>(
    value: &'a [u8],
    policy: &Policy,
    mut check: impl FnMut(&Tlv<'a>) -> Result<(), Error>,
) -> Result<&'a [u8], Error> {
    let seq = sequence(value, policy)?;
    let mut count = 0usize;
    for child in kids(&seq) {
        check(&child?)?;
        count += 1;
    }
    if count == 0 {
        return Err(Error::structure(StructureKind::EmptySequence, seq.offset()));
    }
    Ok(seq.content())
}

/// One pair of `PolicyMappings`. RFC 5280 4.2.1.5.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PolicyMapping<'a> {
    /// `issuerDomainPolicy`.
    pub issuer_domain_policy: ObjectIdentifier<'a>,
    /// `subjectDomainPolicy`.
    pub subject_domain_policy: ObjectIdentifier<'a>,
}

fn mapping<'a>(field: &Tlv<'a>) -> Result<PolicyMapping<'a>, Error> {
    if !is_sequence(field) {
        return Err(unexpected(field));
    }
    let mut it = kids(field);
    let issuer_domain_policy = oid_of(&take(&mut it, parent_end(field))?)?;
    let subject_domain_policy = oid_of(&take(&mut it, parent_end(field))?)?;
    finished(&mut it)?;
    Ok(PolicyMapping {
        issuer_domain_policy,
        subject_domain_policy,
    })
}

/// `PolicyMappings`: a non-empty sequence of pairs. That a policy must not be mapped to or from `anyPolicy`
/// (RFC 5280 4.2.1.5 paragraph 3) is a validator's rule and is not checked here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PolicyMappings<'a> {
    content: &'a [u8],
}

impl<'a> PolicyMappings<'a> {
    /// Decode the value of `policyMappings`.
    ///
    /// # Errors
    /// Not a non-empty `SEQUENCE OF SEQUENCE { OBJECT IDENTIFIER, OBJECT IDENTIFIER }`.
    pub fn decode(value: &'a [u8], policy: &Policy) -> Result<Self, Error> {
        let content = non_empty(value, policy, |f| mapping(f).map(|_| ()))?;
        Ok(Self { content })
    }

    /// The pairs, in the order encoded.
    #[must_use]
    pub fn iter(&self) -> Entries<'a, PolicyMapping<'a>> {
        Entries {
            rest: self.content,
            parse: |t| mapping(t).ok(),
        }
    }
}

impl<'a> IntoIterator for &PolicyMappings<'a> {
    type Item = PolicyMapping<'a>;
    type IntoIter = Entries<'a, PolicyMapping<'a>>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

/// `PolicyConstraints`. RFC 5280 4.2.1.11.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PolicyConstraints {
    /// `requireExplicitPolicy [0]`, a `SkipCerts`.
    pub require_explicit_policy: Option<u64>,
    /// `inhibitPolicyMapping [1]`, a `SkipCerts`.
    pub inhibit_policy_mapping: Option<u64>,
}

impl PolicyConstraints {
    /// Decode the value of `policyConstraints`.
    ///
    /// # Errors
    /// Not `SEQUENCE { [0] INTEGER (0..MAX) OPTIONAL, [1] INTEGER (0..MAX) OPTIONAL }` in that order, a value
    /// that is negative or beyond `u64`, or an empty sequence (RFC 5280 4.2.1.11 paragraph 5: a CA MUST NOT
    /// issue one, and the profile does not say what a client does; this reader refuses it, as it refuses an
    /// empty `nameConstraints`).
    pub fn decode(value: &[u8], policy: &Policy) -> Result<Self, Error> {
        let seq = sequence(value, policy)?;
        let mut it = kids(&seq);
        let mut next = pull(&mut it)?;
        let mut out = Self {
            require_explicit_policy: None,
            inhibit_policy_mapping: None,
        };
        if let Some(f) = next.filter(|f| is_context(f, 0, false)) {
            out.require_explicit_policy = Some(implicit_unsigned(&f)?);
            next = pull(&mut it)?;
        }
        if let Some(f) = next.filter(|f| is_context(f, 1, false)) {
            out.inhibit_policy_mapping = Some(implicit_unsigned(&f)?);
            next = pull(&mut it)?;
        }
        if let Some(extra) = next {
            return Err(unexpected(&extra));
        }
        if out.require_explicit_policy.is_none() && out.inhibit_policy_mapping.is_none() {
            return Err(Error::structure(
                StructureKind::NothingPresent,
                seq.offset(),
            ));
        }
        Ok(out)
    }
}

/// `InhibitAnyPolicy ::= SkipCerts`. RFC 5280 4.2.1.14.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InhibitAnyPolicy {
    /// The number of additional certificates before `anyPolicy` is no longer permitted.
    pub skip_certs: u64,
}

impl InhibitAnyPolicy {
    /// Decode the value of `inhibitAnyPolicy`.
    ///
    /// # Errors
    /// Not one `INTEGER (0..MAX)` that fits `u64`.
    pub fn decode(value: &[u8], policy: &Policy) -> Result<Self, Error> {
        let tlv = parse_exact(value, &policy.limits)?;
        Ok(Self {
            skip_certs: unsigned(&tlv)?,
        })
    }
}

/// `PrivateKeyUsagePeriod`. RFC 5280 A.2 (RFC 5280 section 1 says the extension is neither deprecated nor
/// recommended for the Internet PKI). Both times are `GeneralizedTime` in the profile's form
/// (`YYYYMMDDHHMMSSZ`); that `notBefore` is not after `notAfter` is not checked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PrivateKeyUsagePeriod<'a> {
    /// `notBefore [0]`.
    pub not_before: Option<Time<'a>>,
    /// `notAfter [1]`.
    pub not_after: Option<Time<'a>>,
}

/// An implicitly tagged `GeneralizedTime`: the tag replaces the universal identifier octets.
fn implicit_generalized<'a>(field: &Tlv<'a>) -> Result<Time<'a>, Error> {
    let fields = parse_rfc5280_generalized_time(field.content()).map_err(|e| inside(e, field))?;
    if !fields.is_calendar_date() {
        return Err(Error::structure(
            StructureKind::NotACalendarDate,
            field.offset() + field.header().len(),
        ));
    }
    let unix = days_from_civil(i32::from(fields.year), fields.month, fields.day) * 86_400
        + i64::from(fields.hour) * 3600
        + i64::from(fields.minute.unwrap_or(0)) * 60
        + i64::from(fields.second.unwrap_or(0));
    Ok(Time {
        kind: TimeKind::Generalized,
        content: field.content(),
        unix,
    })
}

impl<'a> PrivateKeyUsagePeriod<'a> {
    /// Decode the value of `privateKeyUsagePeriod`.
    ///
    /// # Errors
    /// Not `SEQUENCE { [0] GeneralizedTime OPTIONAL, [1] GeneralizedTime OPTIONAL }` in that order, a time
    /// outside the profile's form or on a day that does not exist, or neither time present (the module says
    /// one MUST be).
    pub fn decode(value: &'a [u8], policy: &Policy) -> Result<Self, Error> {
        let seq = sequence(value, policy)?;
        let mut it = kids(&seq);
        let mut next = pull(&mut it)?;
        let mut out = Self {
            not_before: None,
            not_after: None,
        };
        if let Some(f) = next.filter(|f| is_context(f, 0, false)) {
            out.not_before = Some(implicit_generalized(&f)?);
            next = pull(&mut it)?;
        }
        if let Some(f) = next.filter(|f| is_context(f, 1, false)) {
            out.not_after = Some(implicit_generalized(&f)?);
            next = pull(&mut it)?;
        }
        if let Some(extra) = next {
            return Err(unexpected(&extra));
        }
        if out.not_before.is_none() && out.not_after.is_none() {
            return Err(Error::structure(
                StructureKind::NothingPresent,
                seq.offset(),
            ));
        }
        Ok(out)
    }
}

/// One `Attribute` of `SubjectDirectoryAttributes`: a type and a non-empty set of values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DirectoryAttribute<'a> {
    /// `type`.
    pub oid: ObjectIdentifier<'a>,
    values: &'a [u8],
}

impl<'a> DirectoryAttribute<'a> {
    /// The values of the set, in the order encoded, each as an [`Attribute`] with this type so that
    /// [`Attribute::typed_value`] reads it.
    #[must_use]
    pub fn values(&self) -> DirectoryValues<'a> {
        DirectoryValues {
            oid: self.oid,
            rest: self.values,
        }
    }
}

/// Iterator over the values of a [`DirectoryAttribute`].
#[derive(Clone, Debug)]
pub struct DirectoryValues<'a> {
    oid: ObjectIdentifier<'a>,
    rest: &'a [u8],
}

impl<'a> Iterator for DirectoryValues<'a> {
    type Item = Attribute<'a>;

    fn next(&mut self) -> Option<Attribute<'a>> {
        if self.rest.is_empty() {
            return None;
        }
        let (tlv, rest) = Tlv::parse(self.rest, Mode::Der, &LOOSE).ok()?;
        self.rest = rest;
        Some(Attribute {
            oid: self.oid,
            value: tlv.encoding(),
        })
    }
}

fn directory_attribute<'a>(
    field: &Tlv<'a>,
    policy: &Policy,
) -> Result<DirectoryAttribute<'a>, Error> {
    if !is_sequence(field) {
        return Err(unexpected(field));
    }
    let mut it = kids(field);
    let oid = oid_of(&take(&mut it, parent_end(field))?)?;
    let set = take(&mut it, parent_end(field))?;
    finished(&mut it)?;
    if !is_universal(&set, SET_OF, true) {
        return Err(unexpected(&set));
    }
    let mut count = 0usize;
    let mut previous: Option<&[u8]> = None;
    for value in kids(&set) {
        let value = value?;
        if let Some(before) = previous {
            if !policy.accept_unordered_set_of && setof_greater(before, value.encoding()) {
                return Err(Error::structure(StructureKind::SetOfOrder, value.offset()));
            }
        }
        previous = Some(value.encoding());
        count += 1;
    }
    if count == 0 {
        // RFC 5280 A.1: "at least one value is required".
        return Err(Error::structure(StructureKind::EmptySequence, set.offset()));
    }
    Ok(DirectoryAttribute {
        oid,
        values: set.content(),
    })
}

/// `SubjectDirectoryAttributes`: a non-empty sequence of attributes, each with at least one value. The values
/// of a set must be in DER order unless [`Policy::accept_unordered_set_of`]. RFC 5280 4.2.1.8, A.1 (`Attribute`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SubjectDirectoryAttributes<'a> {
    content: &'a [u8],
}

impl<'a> SubjectDirectoryAttributes<'a> {
    /// Decode the value of `subjectDirectoryAttributes`.
    ///
    /// # Errors
    /// Not a non-empty `SEQUENCE OF SEQUENCE { OBJECT IDENTIFIER, SET OF ANY }` with a non-empty set.
    pub fn decode(value: &'a [u8], policy: &Policy) -> Result<Self, Error> {
        let content = non_empty(value, policy, |f| {
            directory_attribute(f, policy).map(|_| ())
        })?;
        Ok(Self { content })
    }

    /// The attributes, in the order encoded.
    #[must_use]
    pub fn iter(&self) -> Entries<'a, DirectoryAttribute<'a>> {
        Entries {
            rest: self.content,
            parse: |t| directory_attribute(t, &Policy::LENIENT).ok(),
        }
    }
}

impl<'a> IntoIterator for &SubjectDirectoryAttributes<'a> {
    type Item = DirectoryAttribute<'a>;
    type IntoIter = Entries<'a, DirectoryAttribute<'a>>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

/// `noRevAvail`: the value is `NULL` (`0500`). RFC 9608 2.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NoRevAvail;

impl NoRevAvail {
    /// Decode the value of `noRevAvail`.
    ///
    /// # Errors
    /// Not exactly the DER encoding of `NULL`. That the extension is non-critical, absent from a CA
    /// certificate, and absent beside the CRL and OCSP pointers (RFC 9608 2 and 3) are checks of a validator or
    /// a lint, not made here.
    pub fn decode(value: &[u8], policy: &Policy) -> Result<Self, Error> {
        let tlv = parse_exact(value, &policy.limits)?;
        if !is_universal(&tlv, NULL, false) {
            return Err(unexpected(&tlv));
        }
        berkit::null::decode(tlv.content(), Mode::Der).map_err(|e| inside(e, &tlv))?;
        Ok(Self)
    }
}

impl ParsedExtension<'_> {
    /// True when this extension is `noRevAvail` (by object identifier only).
    #[must_use]
    pub fn is_no_rev_avail(&self) -> bool {
        oids::is(&self.oid, oids::NO_REV_AVAIL)
    }
}

impl AlgorithmIdentifier<'_> {
    /// True for the placeholder signature algorithm of an unsigned certificate: `id-alg-unsigned` with the
    /// parameters omitted (RFC 9925 3.1 and A: `PARAMS ARE absent`). Such a signature is never valid (RFC 9925
    /// 4); this only recognises the placeholder.
    #[must_use]
    pub fn is_unsigned(&self) -> bool {
        self.parameters.is_none() && oids::is(&self.oid, oids::ID_ALG_UNSIGNED)
    }
}

/// `DisplayText`, by the alternative it was encoded as. RFC 5280 A.2 (`DisplayText`); RFC 6818 3 changes which
/// alternatives a CA should use (UTF8String preferred; VisibleString and BMPString acceptable; IA5String not),
/// and a reader keeps all four.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum DisplayText<'a> {
    /// `IA5String`, 7-bit.
    Ia5(&'a str),
    /// `VisibleString`, within its alphabet.
    Visible(&'a str),
    /// `BMPString`: UTF-16BE octets, two per character, surrogates refused.
    Bmp(&'a [u8]),
    /// `UTF8String`, valid UTF-8.
    Utf8(&'a str),
}

impl DisplayText<'_> {
    /// The length in characters: octets for `IA5String` and `VisibleString`, code points for `UTF8String`,
    /// two-octet cells for `BMPString`.
    #[must_use]
    pub fn char_count(&self) -> usize {
        match self {
            Self::Ia5(s) | Self::Visible(s) => s.len(),
            Self::Utf8(s) => s.chars().count(),
            Self::Bmp(b) => b.len() / 2,
        }
    }

    /// True when the length is within `SIZE (1..200)`. A decoded value is never empty, but may be longer:
    /// RFC 5280 4.2.1.4 paragraph 12 says certificate users SHOULD handle more than 200 characters gracefully,
    /// so the decoder keeps such a text and this says it was out of bounds.
    #[must_use]
    pub fn within_size_limit(&self) -> bool {
        (1..=200).contains(&self.char_count())
    }
}

fn display_text<'a>(field: &Tlv<'a>) -> Result<DisplayText<'a>, Error> {
    let tag = field.tag();
    if tag.class != berkit::tag::Class::Universal || tag.constructed {
        return Err(unexpected(field));
    }
    let c = field.content();
    let text = |check: fn(&[u8]) -> Result<(), BerError>| -> Result<&'a str, Error> {
        check(c).map_err(|e| inside(e, field))?;
        core::str::from_utf8(c).map_err(|_| bad_contents(field))
    };
    let out = match tag.number {
        IA5_STRING => DisplayText::Ia5(text(berkit::strings::validate_ia5)?),
        VISIBLE_STRING => DisplayText::Visible(text(berkit::strings::validate_visible)?),
        UTF8_STRING => DisplayText::Utf8(text(berkit::strings::validate_utf8)?),
        BMP_STRING => {
            berkit::strings::validate_bmp(c).map_err(|e| inside(e, field))?;
            DisplayText::Bmp(c)
        }
        _ => return Err(unexpected(field)),
    };
    if out.char_count() == 0 {
        // The lower bound of `SIZE (1..200)`.
        return Err(bad_contents(field));
    }
    Ok(out)
}

/// `NoticeReference`. RFC 5280 A.2.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NoticeReference<'a> {
    /// `organization`.
    pub organization: DisplayText<'a>,
    numbers: &'a [u8],
}

impl<'a> NoticeReference<'a> {
    /// `noticeNumbers`: the contents octets of each `INTEGER`, minimal two's complement, in the order encoded.
    /// The sequence may be empty.
    #[must_use]
    pub fn notice_numbers(&self) -> Entries<'a, &'a [u8]> {
        Entries {
            rest: self.numbers,
            parse: |t| Some(t.content()),
        }
    }
}

fn notice_reference<'a>(field: &Tlv<'a>) -> Result<NoticeReference<'a>, Error> {
    let mut it = kids(field);
    let organization = display_text(&take(&mut it, parent_end(field))?)?;
    let numbers = take(&mut it, parent_end(field))?;
    finished(&mut it)?;
    if !is_sequence(&numbers) {
        return Err(unexpected(&numbers));
    }
    for n in kids(&numbers) {
        let n = n?;
        if !is_universal(&n, INTEGER, false) {
            return Err(unexpected(&n));
        }
        berkit::integer::decode(n.content(), Mode::Der).map_err(|e| inside(e, &n))?;
    }
    Ok(NoticeReference {
        organization,
        numbers: numbers.content(),
    })
}

/// `UserNotice`. RFC 5280 A.2 and 4.2.1.4 paragraphs 8 to 12.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UserNotice<'a> {
    /// `noticeRef`.
    pub notice_ref: Option<NoticeReference<'a>>,
    /// `explicitText`.
    pub explicit_text: Option<DisplayText<'a>>,
}

/// A policy qualifier read by its identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Qualifier<'a> {
    /// `id-qt-cps`: `CPSuri ::= IA5String`.
    CpsUri(&'a str),
    /// `id-qt-unotice`.
    UserNotice(UserNotice<'a>),
    /// Any other identifier: the qualifier stays in [`PolicyQualifierInfo::qualifier`].
    Unknown,
}

impl<'a> PolicyQualifierInfo<'a> {
    /// Read the qualifier as the type its identifier names. An unknown identifier is [`Qualifier::Unknown`].
    ///
    /// # Errors
    /// The qualifier of a known identifier is not that type. Offsets count from the start of
    /// [`PolicyQualifierInfo::qualifier`].
    pub fn typed(&self, policy: &Policy) -> Result<Qualifier<'a>, Error> {
        if oids::is(&self.id, oids::QT_CPS) {
            let tlv = parse_exact(self.qualifier, &policy.limits)?;
            if !is_universal(&tlv, IA5_STRING, false) {
                return Err(unexpected(&tlv));
            }
            berkit::strings::validate_ia5(tlv.content()).map_err(|e| inside(e, &tlv))?;
            let s = core::str::from_utf8(tlv.content()).map_err(|_| bad_contents(&tlv))?;
            Ok(Qualifier::CpsUri(s))
        } else if oids::is(&self.id, oids::QT_UNOTICE) {
            let seq = sequence(self.qualifier, policy)?;
            let mut it = kids(&seq);
            let mut next = pull(&mut it)?;
            let mut out = UserNotice {
                notice_ref: None,
                explicit_text: None,
            };
            if let Some(f) = next.filter(is_sequence) {
                out.notice_ref = Some(notice_reference(&f)?);
                next = pull(&mut it)?;
            }
            if let Some(f) = next {
                out.explicit_text = Some(display_text(&f)?);
                finished(&mut it)?;
            }
            Ok(Qualifier::UserNotice(out))
        } else {
            Ok(Qualifier::Unknown)
        }
    }
}

/// The contents of an `SmtpUTF8Mailbox` (`UTF8String (SIZE (1..MAX))`), from the complete encoding of the
/// element inside the `[0]` of an `otherName`. RFC 9598 3 and A.
///
/// # Errors
/// Not one `UTF8String`, empty, not valid UTF-8, or beginning with a byte order mark (RFC 9598 3 paragraph 6).
/// The `Mailbox` grammar of RFC 6531, the A-label and lower-case rules for the domain, and the rule that the
/// local part must be non-ASCII (RFC 9598 3 paragraphs 4 and 5) are not checked: they are a lint's.
pub fn smtp_utf8_mailbox<'a>(encoding: &'a [u8], policy: &Policy) -> Result<&'a str, Error> {
    let tlv = parse_exact(encoding, &policy.limits)?;
    if !is_universal(&tlv, UTF8_STRING, false) {
        return Err(unexpected(&tlv));
    }
    let c = tlv.content();
    if c.is_empty() || c.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Err(bad_contents(&tlv));
    }
    berkit::strings::validate_utf8(c).map_err(|e| inside(e, &tlv))?;
    core::str::from_utf8(c).map_err(|_| bad_contents(&tlv))
}

impl<'a> GeneralName<'a> {
    /// For an `otherName` whose `type-id` is `id-on-SmtpUTF8Mailbox`, the mailbox; `None` for any other name.
    /// RFC 9598 3.
    #[must_use]
    pub fn smtp_utf8_mailbox(&self, policy: &Policy) -> Option<Result<&'a str, Error>> {
        match self {
            Self::OtherName { type_id, value }
                if oids::is(type_id, oids::ID_ON_SMTP_UTF8_MAILBOX) =>
            {
                Some(smtp_utf8_mailbox(value, policy))
            }
            _ => None,
        }
    }
}

/// The labels of a `dNSName` that begin with the ACE prefix `xn--` (compared without regard to case): the
/// A-labels RFC 9549 2.3 puts in a certificate in place of U-labels. Punycode is not decoded and the label is
/// not validated as IDNA.
pub fn a_labels(dns_name: &str) -> impl Iterator<Item = &str> {
    dns_name.split('.').filter(|label| {
        label
            .as_bytes()
            .get(..4)
            .is_some_and(|p| p.eq_ignore_ascii_case(b"xn--"))
    })
}
