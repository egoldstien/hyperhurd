//! Opt-in strict profile checks (`Inputs::strict_profile`, default off). They are not part of RFC 5280 section 6:
//! they measure a certificate against the profile of Appendix A and 4.2.1.1 and 4.2.1.2, which real certificates
//! break, so they refuse a path only when the caller asks.
//!
//! - **Upper bounds** (RFC 5280 A.1, "specifications of Upper Bounds MUST be regarded as mandatory"): the `ub-*`
//!   limits on the attribute types of a name, measured in characters (A.1 paragraph 164: "upper bounds on string
//!   types ... are measured in characters"). [`violations`] reports them without refusing anything; x509kit's profile
//!   lint has no such finding, so the measurement is made here. The attribute types and their bounds are those of
//!   A.1: the five `X520name` attributes (name, surname, givenName, initials, generationQualifier) are bounded by
//!   `ub-name`, commonName by `ub-common-name`, localityName and stateOrProvinceName by their own bounds,
//!   organizationName and organizationalUnitName and title likewise, pseudonym by `ub-pseudonym`, serialNumber by
//!   `ub-serial-number`, `emailAddress` by `ub-emailaddress-length`, and countryName is exactly 2 characters. Every
//!   one of those is `SIZE (1..ub)`, so an empty value is a violation too. The X.411 bounds of the rest of the list
//!   concern types (O/R addresses) that RFC 5280 does not carry in a name.
//! - **Key identifiers** (RFC 5280 4.2.1.2 paragraph 2 and 4.2.1.1): a CA certificate's subject key identifier is
//!   what the certificates it issues carry as their authority key identifier. RFC 5280 says applications need not
//!   check the match; [`key_identifier_mismatch`] is the check, applied only under the strict profile.
//! - **The profile lint** (RFC 5280 4 and the RFC 9608 rules): x509kit's `profile::lint_with`, run over every certificate of the
//!   path. [`disposition`] says which of its findings are fatal (a MUST of a conforming CA, `Reason::ProfileViolation`) and which are
//!   warnings (a SHOULD, [`Warning`] in `Output::warnings`); `Inputs::profile_waived` names findings the caller accepts.
//!   RFC 5280 6.1 paragraph 3 recommends against profile checks in the algorithm, so all of this is off by default
//!   (`docs/notes/profile.md`).

use crate::names::TeletexMapping;
use crate::reader::CertView;
use alloc::vec::Vec;
use x509kit::profile::Finding;
use x509kit::{AttributeValue, Decoded, Name, oids};

/// One `ub-*` limit of RFC 5280 Appendix A.1 that bounds an attribute of a name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Bound {
    /// `ub-name` (32768): name, surname, givenName, initials, generationQualifier.
    Name,
    /// `ub-common-name` (64).
    CommonName,
    /// `ub-locality-name` (128).
    LocalityName,
    /// `ub-state-name` (128).
    StateName,
    /// `ub-organization-name` (64).
    OrganizationName,
    /// `ub-organizational-unit-name` (64).
    OrganizationalUnitName,
    /// `ub-title` (64).
    Title,
    /// `ub-serial-number` (64).
    SerialNumber,
    /// `ub-pseudonym` (128).
    Pseudonym,
    /// `ub-emailaddress-length` (255).
    EmailAddress,
    /// `X520countryName ::= PrintableString (SIZE (2))`: exactly 2.
    CountryName,
}

impl Bound {
    /// The identifier of the bound in the ASN.1 module.
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::Name => "ub-name",
            Self::CommonName => "ub-common-name",
            Self::LocalityName => "ub-locality-name",
            Self::StateName => "ub-state-name",
            Self::OrganizationName => "ub-organization-name",
            Self::OrganizationalUnitName => "ub-organizational-unit-name",
            Self::Title => "ub-title",
            Self::SerialNumber => "ub-serial-number",
            Self::Pseudonym => "ub-pseudonym",
            Self::EmailAddress => "ub-emailaddress-length",
            Self::CountryName => "X520countryName",
        }
    }

    /// The smallest number of characters the type allows: 1, except 2 for a country name.
    #[must_use]
    pub const fn min(self) -> usize {
        match self {
            Self::CountryName => 2,
            _ => 1,
        }
    }

    /// The largest number of characters the type allows.
    #[must_use]
    pub const fn max(self) -> usize {
        match self {
            Self::Name => 32768,
            Self::CommonName
            | Self::OrganizationName
            | Self::OrganizationalUnitName
            | Self::Title
            | Self::SerialNumber => 64,
            Self::LocalityName | Self::StateName | Self::Pseudonym => 128,
            Self::EmailAddress => 255,
            Self::CountryName => 2,
        }
    }
}

/// The bound of an attribute type, if RFC 5280 A.1 gives it one.
fn bound_of(oid: &x509kit::ObjectIdentifier<'_>) -> Option<Bound> {
    let is = |arcs: &[u64]| oids::is(oid, arcs);
    Some(
        if is(oids::AT_NAME)
            || is(oids::AT_SURNAME)
            || is(oids::AT_GIVEN_NAME)
            || is(oids::AT_INITIALS)
            || is(oids::AT_GENERATION_QUALIFIER)
        {
            Bound::Name
        } else if is(oids::AT_COMMON_NAME) {
            Bound::CommonName
        } else if is(oids::AT_LOCALITY_NAME) {
            Bound::LocalityName
        } else if is(oids::AT_STATE_OR_PROVINCE_NAME) {
            Bound::StateName
        } else if is(oids::AT_ORGANIZATION_NAME) {
            Bound::OrganizationName
        } else if is(oids::AT_ORGANIZATIONAL_UNIT_NAME) {
            Bound::OrganizationalUnitName
        } else if is(oids::AT_TITLE) {
            Bound::Title
        } else if is(oids::AT_SERIAL_NUMBER) {
            Bound::SerialNumber
        } else if is(oids::AT_PSEUDONYM) {
            Bound::Pseudonym
        } else if is(oids::EMAIL_ADDRESS) {
            Bound::EmailAddress
        } else if is(oids::AT_COUNTRY_NAME) {
            Bound::CountryName
        } else {
            return None;
        },
    )
}

/// One attribute value outside the size its type allows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BoundViolation {
    /// The limit the value breaks.
    pub bound: Bound,
    /// The length of the value in characters.
    pub length: usize,
}

/// The length of a value in characters, or `None` when it cannot be told: a type that is not a string, a
/// `TeletexString` without a mapping (a T.61 character takes one to four octets, so the octet count would overstate
/// it), or a `BMPString` or `UniversalString` whose octets are not whole characters.
fn characters(value: AttributeValue<'_>, teletex: TeletexMapping) -> Option<usize> {
    match value {
        AttributeValue::Utf8(s) => Some(s.chars().count()),
        AttributeValue::Printable(s) | AttributeValue::Ia5(s) => Some(s.len()),
        AttributeValue::Bmp(b) => (b.len() % 2 == 0).then_some(b.len() / 2),
        AttributeValue::Universal(b) => (b.len() % 4 == 0).then_some(b.len() / 4),
        AttributeValue::Teletex(b) => (teletex == TeletexMapping::Latin1).then_some(b.len()),
        _ => None,
    }
}

/// Every attribute of `name` whose value breaks the `SIZE` constraint of its type in RFC 5280 Appendix A.1, in the
/// order of the name. A value that is not a string of a known alphabet, or whose length in characters cannot be told
/// (see [`TeletexMapping`]), is not reported.
#[must_use]
pub fn violations(name: Name<'_>, teletex: TeletexMapping) -> Vec<BoundViolation> {
    let mut out = Vec::new();
    for rdn in name.rdns() {
        for attribute in rdn.attributes() {
            let Some(bound) = bound_of(&attribute.oid) else {
                continue;
            };
            let Ok(value) = attribute.typed_value() else {
                continue;
            };
            let Some(length) = characters(value, teletex) else {
                continue;
            };
            if length < bound.min() || length > bound.max() {
                out.push(BoundViolation { bound, length });
            }
        }
    }
    out
}

/// The first violation in `name`, as [`violations`] lists them.
#[must_use]
pub fn first_violation(name: Name<'_>, teletex: TeletexMapping) -> Option<BoundViolation> {
    violations(name, teletex).into_iter().next()
}

/// True when `cert` carries an authority key identifier with a `keyIdentifier` and `issuer` carries a subject key
/// identifier, and the two differ. Either one absent, or either not decoding (the extension step refuses that), is
/// no mismatch: there is nothing to compare.
#[must_use]
pub fn key_identifier_mismatch(cert: &CertView<'_>, issuer: &CertView<'_>) -> bool {
    let Ok(Some((_, Decoded::AuthorityKeyIdentifier(aki)))) =
        cert.decoded(oids::AUTHORITY_KEY_IDENTIFIER)
    else {
        return false;
    };
    let Some(wanted) = aki.key_identifier else {
        return false;
    };
    let Ok(Some((_, Decoded::SubjectKeyIdentifier(have)))) =
        issuer.decoded(oids::SUBJECT_KEY_IDENTIFIER)
    else {
        return false;
    };
    wanted != have
}

/// What [`Inputs::strict_profile`](crate::Inputs::strict_profile) does with a finding of x509kit's profile lint.
///
/// The mapping is [`disposition`]. It follows the text the finding comes from: a rule that says MUST or MUST NOT of
/// a conforming CA is [`Disposition::Fatal`] (the path is refused with [`crate::Reason::ProfileViolation`]), a rule
/// that says SHOULD or SHOULD NOT is [`Disposition::Warning`] (the path is accepted and the finding is returned in
/// [`crate::Output::warnings`]). Neither is part of RFC 5280 section 6: section 6.1 asks a validator for none of
/// them, so the whole mechanism is off unless the caller sets `strict_profile`, and a finding the caller accepts
/// can be named in `Inputs::profile_waived`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Disposition {
    /// The path is refused.
    Fatal,
    /// The path is accepted and the finding is reported.
    Warning,
}

/// The disposition of `finding` under the strict profile.
///
/// The eleven `Size*` findings are the `ub-*` upper bounds of RFC 5280 A.1, the rule that [`violations`] measures and
/// `Inputs::strict_profile` refuses first as `Reason::UpperBoundExceeded`; the lint's version is the same rule without the
/// Latin-1 reading of `TeletexString`, so through `validate` it is reached only for a value that the own measurement
/// does not count (an empty `TeletexString` under [`TeletexMapping::Refuse`]).
///
/// Every finding that x509kit's lint has today is listed, so that a change of its [`Requirement`](x509kit::profile::Requirement)
/// is a change here that a test has to see: `Must` findings are fatal, `Should` findings are warnings. The two
/// findings of RFC 9608 3 that are fatal anyway (`NoRevAvailInCa`, `NoRevAvailWithRevocationInfo`) are listed
/// as fatal here and are caught by the profile step first when the profile is on. A finding the lint gains later
/// follows its own requirement: a `Must` is fatal, anything else a warning.
#[must_use]
pub fn disposition(finding: Finding) -> Disposition {
    match finding {
        Finding::SerialTooLong
        | Finding::SerialNotPositive
        | Finding::UniqueIdentifiersPresent
        | Finding::ValidityTimeEncoding
        | Finding::SignatureAlgorithmParameters
        | Finding::MalformedExtension
        | Finding::CaSubjectEmpty
        | Finding::EmptySubjectWithoutAltName
        | Finding::EmptySubjectAltNameNotCritical
        | Finding::AltNameEmptyName
        | Finding::AltNameDnsSpace
        | Finding::BasicConstraintsNotCritical
        | Finding::KeyCertSignWithoutCa
        | Finding::PathLenWithoutCa
        | Finding::PathLenWithoutKeyCertSign
        | Finding::CaWithoutKeyUsage
        | Finding::CaWithoutSubjectKeyIdentifier
        | Finding::MissingAuthorityKeyIdentifier
        | Finding::AuthorityKeyIdentifierCritical
        | Finding::SubjectKeyIdentifierCritical
        | Finding::NameConstraintsNotCritical
        | Finding::PolicyConstraintsNotCritical
        | Finding::InhibitAnyPolicyNotCritical
        | Finding::SubjectDirectoryAttributesCritical
        | Finding::AuthorityInfoAccessCritical
        | Finding::SubjectInfoAccessCritical
        | Finding::FreshestCrlCritical
        | Finding::NoRevAvailCritical
        | Finding::NoRevAvailInCa
        | Finding::NoRevAvailWithRevocationInfo
        | Finding::SizeName
        | Finding::SizeCommonName
        | Finding::SizeLocalityName
        | Finding::SizeStateName
        | Finding::SizeOrganizationName
        | Finding::SizeOrganizationalUnitName
        | Finding::SizeTitle
        | Finding::SizeSerialNumber
        | Finding::SizePseudonym
        | Finding::SizeEmailAddress
        | Finding::SizeCountryName
        | Finding::KeyUsageNotMinimal
        | Finding::ReasonFlagsNotMinimal => Disposition::Fatal,
        Finding::LegacyStringInSubject
        | Finding::LegacyStringInIssuer
        | Finding::AltNameCriticalWithSubject
        | Finding::KeyUsageNotCritical
        | Finding::EndEntityWithoutSubjectKeyIdentifier
        | Finding::PolicyMappingsNotCritical
        | Finding::CrlDistributionPointsCritical
        | Finding::AnyExtendedKeyUsageCritical => Disposition::Warning,
        other => match other.requirement() {
            x509kit::profile::Requirement::Must => Disposition::Fatal,
            x509kit::profile::Requirement::Should => Disposition::Warning,
        },
    }
}

/// A SHOULD-level finding of x509kit's profile lint on one certificate of an accepted path
/// ([`crate::Output::warnings`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Warning {
    /// The path position, 0 for the certificate issued by the trust anchor.
    pub index: usize,
    /// The finding.
    pub finding: Finding,
}

/// What the lint says about `cert` once the caller's waivers are removed: the first fatal finding, and the warnings
/// (appended to `warnings`, tagged with `index`).
pub(crate) fn lint(
    cert: &CertView<'_>,
    index: usize,
    waived: &[Finding],
    warnings: &mut Vec<Warning>,
) -> Option<Finding> {
    let mut fatal = None;
    for finding in &cert.profile_findings() {
        if waived.contains(&finding) {
            continue;
        }
        match disposition(finding) {
            Disposition::Fatal => {
                fatal.get_or_insert(finding);
            }
            _ => warnings.push(Warning { index, finding }),
        }
    }
    fatal
}
