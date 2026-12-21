//! `Extensions` and `Extension`: the list, its critical flags, and the dispatch to typed decoders.
//! RFC 5280 4.1 (`extensions`), 4.2 and A.1 (`Extension`).

use berkit::Mode;
use berkit::oid::ObjectIdentifier;
use berkit::tlv::{Limits, Tlv};

use crate::der::{
    BOOLEAN, LOOSE, OBJECT_IDENTIFIER, OCTET_STRING, finished, is_sequence, is_universal, kids,
    parent_end, take, unexpected,
};
use crate::error::{Error, StructureKind};
use crate::extvals::{
    AuthorityInfoAccess, AuthorityKeyIdentifier, BasicConstraints, CertificatePolicies,
    CrlDistributionPoints, ExtendedKeyUsage, KeyUsage, NameConstraints,
};
use crate::extvals_more::{
    InhibitAnyPolicy, NoRevAvail, PolicyConstraints, PolicyMappings, PrivateKeyUsagePeriod,
    SubjectDirectoryAttributes,
};
use crate::general_name::GeneralNames;
use crate::oids;
use crate::policy::Policy;

/// `Extensions`, or the absence of the field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Extensions<'a> {
    content: Option<&'a [u8]>,
    accept_encoded_default_critical: bool,
    limits: Limits,
}

impl<'a> Extensions<'a> {
    /// No extensions at all (`[3]` absent).
    pub(crate) const fn none() -> Self {
        Self {
            content: None,
            accept_encoded_default_critical: false,
            limits: Policy::STRICT.limits,
        }
    }

    /// True when `[3]` is absent. An empty sequence is never returned: it is
    /// [`StructureKind::EmptyExtensions`].
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.content.is_none()
    }

    /// Each extension, parsed or unparsed, in the order encoded.
    #[must_use]
    pub const fn iter(&self) -> ExtensionIter<'a> {
        ExtensionIter {
            rest: match self.content {
                Some(content) => content,
                None => &[],
            },
            accept_default: self.accept_encoded_default_critical,
            limits: self.limits,
        }
    }

    /// The parsed extension with these object identifier arcs (see [`oids`]), if there is one. There is at most
    /// one: a second is a read error.
    #[must_use]
    pub fn find(&self, arcs: &[u64]) -> Option<ParsedExtension<'a>> {
        self.iter().find_map(|e| match e {
            Extension::Parsed(p) if oids::is(&p.oid, arcs) => Some(p),
            _ => None,
        })
    }
}

impl<'a> IntoIterator for &Extensions<'a> {
    type Item = Extension<'a>;
    type IntoIter = ExtensionIter<'a>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

/// Iterator of [`Extension`].
#[derive(Clone, Debug)]
pub struct ExtensionIter<'a> {
    rest: &'a [u8],
    accept_default: bool,
    limits: Limits,
}

impl<'a> Iterator for ExtensionIter<'a> {
    type Item = Extension<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.rest.is_empty() {
            return None;
        }
        let (tlv, rest) = Tlv::parse(self.rest, Mode::Der, &LOOSE).ok()?;
        self.rest = rest;
        Some(classify(&tlv, self.accept_default, &self.limits))
    }
}

/// One `Extension`. RFC 5280 A.1 (`Extension`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Extension<'a> {
    /// `extnID`, `critical`, and the contents of `extnValue` (the DER encoding the octet string holds).
    Parsed(ParsedExtension<'a>),
    /// This extension's bytes are not a parsed `Extension`, or `extnValue` is not one DER encoding.
    /// The slice is the extension's own encoding. Sibling extensions are still returned.
    Unparsed {
        /// The extension encoding, a subslice of the certificate.
        encoding: &'a [u8],
    },
}

/// A parsed extension. An absent `critical` is not critical (the default `FALSE`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParsedExtension<'a> {
    /// `extnID`.
    pub oid: ObjectIdentifier<'a>,
    /// `critical`. False when the boolean is absent.
    pub critical: bool,
    /// Contents of `extnValue`: the DER encoding of the extension value. RFC 5280 4.2 paragraph 2, A.1.
    pub value: &'a [u8],
}

/// An extension value read as its type. Only the extensions RFC 5280 4.2.1 defines and this crate decodes
/// appear; every other value, including a defined one not yet decoded, is [`Decoded::Raw`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Decoded<'a> {
    /// `basicConstraints`.
    BasicConstraints(BasicConstraints),
    /// `keyUsage`.
    KeyUsage(KeyUsage<'a>),
    /// `extKeyUsage`.
    ExtendedKeyUsage(ExtendedKeyUsage<'a>),
    /// `subjectAltName`.
    SubjectAltName(GeneralNames<'a>),
    /// `issuerAltName`.
    IssuerAltName(GeneralNames<'a>),
    /// `subjectKeyIdentifier`: the key identifier octets.
    SubjectKeyIdentifier(&'a [u8]),
    /// `authorityKeyIdentifier`.
    AuthorityKeyIdentifier(AuthorityKeyIdentifier<'a>),
    /// `nameConstraints`: structure only.
    NameConstraints(NameConstraints<'a>),
    /// `certificatePolicies`: structure only.
    CertificatePolicies(CertificatePolicies<'a>),
    /// `cRLDistributionPoints`: structure only.
    CrlDistributionPoints(CrlDistributionPoints<'a>),
    /// `authorityInfoAccess`: structure only.
    AuthorityInfoAccess(AuthorityInfoAccess<'a>),
    /// `policyMappings`: structure only.
    PolicyMappings(PolicyMappings<'a>),
    /// `policyConstraints`.
    PolicyConstraints(PolicyConstraints),
    /// `inhibitAnyPolicy`.
    InhibitAnyPolicy(InhibitAnyPolicy),
    /// `subjectInfoAccess`: the same type as `authorityInfoAccess`.
    SubjectInfoAccess(AuthorityInfoAccess<'a>),
    /// `freshestCRL`: the same type as `cRLDistributionPoints`.
    FreshestCrl(CrlDistributionPoints<'a>),
    /// `privateKeyUsagePeriod`.
    PrivateKeyUsagePeriod(PrivateKeyUsagePeriod<'a>),
    /// `subjectDirectoryAttributes`.
    SubjectDirectoryAttributes(SubjectDirectoryAttributes<'a>),
    /// `noRevAvail` (RFC 9608).
    NoRevAvail(NoRevAvail),
    /// Not decoded by this crate: the value stays in [`ParsedExtension::value`].
    Raw,
}

impl<'a> ParsedExtension<'a> {
    /// Decode the value by the object identifier.
    ///
    /// # Errors
    /// The value is not the type the object identifier names. Offsets count from the start of
    /// [`ParsedExtension::value`]. Whether the extension may be critical, or may appear in this certificate, is
    /// a profile rule this function does not check.
    pub fn decode(&self, policy: &Policy) -> Result<Decoded<'a>, Error> {
        let v = self.value;
        let is = |arcs: &[u64]| oids::is(&self.oid, arcs);
        Ok(if is(oids::BASIC_CONSTRAINTS) {
            Decoded::BasicConstraints(BasicConstraints::decode(v, policy)?)
        } else if is(oids::KEY_USAGE) {
            Decoded::KeyUsage(KeyUsage::decode(v, policy)?)
        } else if is(oids::EXT_KEY_USAGE) {
            Decoded::ExtendedKeyUsage(ExtendedKeyUsage::decode(v, policy)?)
        } else if is(oids::SUBJECT_ALT_NAME) {
            Decoded::SubjectAltName(GeneralNames::decode(v, policy)?)
        } else if is(oids::ISSUER_ALT_NAME) {
            Decoded::IssuerAltName(GeneralNames::decode(v, policy)?)
        } else if is(oids::SUBJECT_KEY_IDENTIFIER) {
            Decoded::SubjectKeyIdentifier(key_identifier(v, policy)?)
        } else if is(oids::AUTHORITY_KEY_IDENTIFIER) {
            Decoded::AuthorityKeyIdentifier(AuthorityKeyIdentifier::decode(v, policy)?)
        } else if is(oids::NAME_CONSTRAINTS) {
            Decoded::NameConstraints(NameConstraints::decode(v, policy)?)
        } else if is(oids::CERTIFICATE_POLICIES) {
            Decoded::CertificatePolicies(CertificatePolicies::decode(v, policy)?)
        } else if is(oids::CRL_DISTRIBUTION_POINTS) {
            Decoded::CrlDistributionPoints(CrlDistributionPoints::decode(v, policy)?)
        } else if is(oids::AUTHORITY_INFO_ACCESS) {
            Decoded::AuthorityInfoAccess(AuthorityInfoAccess::decode(v, policy)?)
        } else if is(oids::POLICY_MAPPINGS) {
            Decoded::PolicyMappings(PolicyMappings::decode(v, policy)?)
        } else if is(oids::POLICY_CONSTRAINTS) {
            Decoded::PolicyConstraints(PolicyConstraints::decode(v, policy)?)
        } else if is(oids::INHIBIT_ANY_POLICY) {
            Decoded::InhibitAnyPolicy(InhibitAnyPolicy::decode(v, policy)?)
        } else if is(oids::SUBJECT_INFO_ACCESS) {
            Decoded::SubjectInfoAccess(AuthorityInfoAccess::decode(v, policy)?)
        } else if is(oids::FRESHEST_CRL) {
            Decoded::FreshestCrl(CrlDistributionPoints::decode(v, policy)?)
        } else if is(oids::PRIVATE_KEY_USAGE_PERIOD) {
            Decoded::PrivateKeyUsagePeriod(PrivateKeyUsagePeriod::decode(v, policy)?)
        } else if is(oids::SUBJECT_DIRECTORY_ATTRIBUTES) {
            Decoded::SubjectDirectoryAttributes(SubjectDirectoryAttributes::decode(v, policy)?)
        } else if is(oids::NO_REV_AVAIL) {
            Decoded::NoRevAvail(NoRevAvail::decode(v, policy)?)
        } else {
            Decoded::Raw
        })
    }
}

/// `KeyIdentifier ::= OCTET STRING`.
fn key_identifier<'a>(value: &'a [u8], policy: &Policy) -> Result<&'a [u8], Error> {
    let tlv = crate::der::parse_exact(value, &policy.limits)?;
    if !is_universal(&tlv, OCTET_STRING, false) {
        return Err(unexpected(&tlv));
    }
    Ok(tlv.content())
}

/// `[3] EXPLICIT Extensions`: one constructed wrapper around one sequence of one or more extensions.
/// X.690 8.14.3. RFC 5280 A.1 (`extensions [3] Extensions OPTIONAL`).
pub(crate) fn extensions_field<'a>(
    field: &Tlv<'a>,
    policy: &Policy,
) -> Result<Extensions<'a>, Error> {
    let mut it = kids(field);
    let seq = take(&mut it, parent_end(field))?;
    finished(&mut it)?;
    extensions_sequence(&seq, policy)
}

/// A bare `Extensions` sequence (a CRL entry's `crlEntryExtensions`, with no `[n]` wrapper), checked as
/// [`extensions_field`] checks its inner sequence.
pub(crate) fn extensions_sequence<'a>(
    seq: &Tlv<'a>,
    policy: &Policy,
) -> Result<Extensions<'a>, Error> {
    if !is_sequence(seq) {
        return Err(unexpected(seq));
    }
    check_extension_list(seq, policy)?;
    Ok(extensions_unchecked(seq.content(), policy))
}

/// The contents of an `Extensions` sequence that [`extensions_sequence`] already accepted under `policy`.
pub(crate) const fn extensions_unchecked<'a>(content: &'a [u8], policy: &Policy) -> Extensions<'a> {
    Extensions {
        content: Some(content),
        accept_encoded_default_critical: policy.accept_encoded_default_critical,
        limits: policy.limits,
    }
}

fn check_extension_list(seq: &Tlv<'_>, policy: &Policy) -> Result<(), Error> {
    let mut count = 0usize;
    for child in kids(seq) {
        let child = child?;
        count += 1;
        if count > policy.max_extensions {
            return Err(Error::structure(
                StructureKind::TooManyExtensions,
                child.offset(),
            ));
        }
        if let Some(oid) = extension_oid(&child) {
            if earlier_oid(seq, child.offset(), &oid) {
                return Err(Error::structure(
                    StructureKind::DuplicateExtension,
                    child.offset(),
                ));
            }
        }
    }
    if count == 0 {
        Err(Error::structure(
            StructureKind::EmptyExtensions,
            seq.offset(),
        ))
    } else {
        Ok(())
    }
}

/// The `extnID` of an extension, read without looking at the rest of it, so that two extensions with the same
/// identifier are found whether or not either is well formed.
fn extension_oid<'a>(field: &Tlv<'a>) -> Option<ObjectIdentifier<'a>> {
    if !is_sequence(field) {
        return None;
    }
    let first = field.children().next()?.ok()?;
    if !is_universal(&first, OBJECT_IDENTIFIER, false) {
        return None;
    }
    ObjectIdentifier::decode(first.content(), Mode::Der).ok()
}

fn earlier_oid(seq: &Tlv<'_>, offset: usize, oid: &ObjectIdentifier<'_>) -> bool {
    for earlier in kids(seq) {
        let Ok(earlier) = earlier else {
            return false;
        };
        if earlier.offset() >= offset {
            break;
        }
        if extension_oid(&earlier).is_some_and(|o| o == *oid) {
            return true;
        }
    }
    false
}

/// Parse one extension. Failure is unparsed, not a certificate error.
fn classify<'a>(field: &Tlv<'a>, accept_default: bool, limits: &Limits) -> Extension<'a> {
    match parsed_extension(field, accept_default, limits) {
        Some(parsed) => Extension::Parsed(parsed),
        None => Extension::Unparsed {
            encoding: field.encoding(),
        },
    }
}

fn parsed_extension<'a>(
    field: &Tlv<'a>,
    accept_default: bool,
    limits: &Limits,
) -> Option<ParsedExtension<'a>> {
    if !is_sequence(field) {
        return None;
    }
    let mut it = field.children();
    let oid_tlv = it.next()?.ok()?;
    if !is_universal(&oid_tlv, OBJECT_IDENTIFIER, false) {
        return None;
    }
    let oid = ObjectIdentifier::decode(oid_tlv.content(), Mode::Der).ok()?;
    let second = it.next()?.ok()?;
    let (critical, value) = if is_universal(&second, BOOLEAN, false) {
        // X.690 11.5: FALSE is the default and is not encoded in DER. An encoded FALSE is accepted only when the
        // policy says so; a boolean berkit rejects never is.
        let b = berkit::boolean::decode(second.content(), Mode::Der).ok()?;
        if !b && !accept_default {
            return None;
        }
        (b, it.next()?.ok()?)
    } else {
        (false, second)
    };
    // DER does not use the constructed form for an octet string. X.690 10.2, 8.7.1.
    if !is_universal(&value, OCTET_STRING, false) {
        return None;
    }
    if Tlv::parse_exact(value.content(), Mode::Der, limits).is_err() {
        return None;
    }
    if it.next().is_some() {
        return None;
    }
    Some(ParsedExtension {
        oid,
        critical,
        value: value.content(),
    })
}
