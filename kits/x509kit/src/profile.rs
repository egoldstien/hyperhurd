//! An optional profile lint: what RFC 5280 asks of a CA that the reader does not enforce.
//!
//! The reader ([`crate::read`]) refuses what is not a certificate. This module is separate: it takes a certificate
//! the reader accepted and reports each place it departs from the profile as a named [`Finding`], never as an error.
//! Nothing here is part of reading, nothing here decides trust, and a certificate with findings is still a
//! certificate. Each finding carries the section it comes from ([`Finding::anchor`]) and whether the text says
//! MUST or SHOULD ([`Finding::requirement`]); the notes in `docs/notes/profile.md` say what was read and what each
//! rule leaves out.
//!
//! The report is a bit set ([`Findings`]), so the lint allocates nothing and cannot fail. A rule that needs an
//! extension looks at the extension only when it decodes; an extension that does not decode is itself a finding
//! ([`Finding::MalformedExtension`]) and the rules that needed it are silent.
//!
//! ```
//! # let der: &[u8] = &[];
//! if let Ok(cert) = x509kit::read(der) {
//!     for finding in x509kit::profile::lint(&cert).iter() {
//!         let _ = (finding.id(), finding.anchor());
//!     }
//! }
//! ```

use berkit::Mode;
use berkit::bitstring::{BitString, named_bit_list_len};

use crate::algorithms_more::SignatureAlgorithm;
use crate::cert::Certificate;
use crate::der::{BIT_STRING, is_context, is_sequence, is_universal, kids, parse_exact};
use crate::ext::{Decoded, Extension, ParsedExtension};
use crate::extvals::{AuthorityKeyIdentifier, BasicConstraints, KeyUsage, KeyUsageBit};
use crate::general_name::{GeneralName, GeneralNames};
use crate::name::{AttributeValue, Name};
use crate::oids;
use crate::policy::Policy;
use crate::pq::PqAlgorithm;

/// How firmly the text of the profile puts a rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Requirement {
    /// The text says MUST or MUST NOT (of a conforming CA).
    Must,
    /// The text says SHOULD or SHOULD NOT (of a conforming CA).
    Should,
}

macro_rules! findings {
    ($($var:ident, $id:literal, $req:ident, $anchor:literal, $desc:literal;)*) => {
        /// One way a certificate departs from the RFC 5280 profile.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        #[non_exhaustive]
        pub enum Finding {
            $(
                #[doc = $desc]
                $var,
            )*
        }

        impl Finding {
            /// Every finding, in declaration order.
            pub const ALL: &'static [Self] = &[$(Self::$var),*];

            /// A short stable identifier, lower case with hyphens.
            #[must_use]
            pub const fn id(self) -> &'static str {
                match self {
                    $(Self::$var => $id,)*
                }
            }

            /// MUST or SHOULD.
            #[must_use]
            pub const fn requirement(self) -> Requirement {
                match self {
                    $(Self::$var => Requirement::$req,)*
                }
            }

            /// The section of the specification the rule comes from.
            #[must_use]
            pub const fn anchor(self) -> &'static str {
                match self {
                    $(Self::$var => $anchor,)*
                }
            }

            /// One sentence, for people.
            #[must_use]
            pub const fn description(self) -> &'static str {
                match self {
                    $(Self::$var => $desc,)*
                }
            }
        }
    };
}

findings! {
    SerialTooLong, "serial-too-long", Must, "RFC 5280 4.1.2.2 paragraph 2",
        "The serial number is longer than 20 octets.";
    SerialNotPositive, "serial-not-positive", Must, "RFC 5280 4.1.2.2 paragraphs 1 and 3",
        "The serial number is zero or negative.";
    UniqueIdentifiersPresent, "unique-identifiers-present", Must, "RFC 5280 4.1.2.8 paragraph 1",
        "The certificate carries an issuer or subject unique identifier.";
    ValidityTimeEncoding, "validity-time-encoding", Must, "RFC 5280 4.1.2.5 paragraph 2",
        "A validity date is not `UTCTime` through 2049 or `GeneralizedTime` from 2050.";
    SignatureAlgorithmParameters, "signature-algorithm-parameters", Must, "RFC 5280 4.1.1.2 and the RFC of the algorithm (RFC 3279, 4055, 5758, 8410)",
        "The signature algorithm identifier carries parameters its own specification does not allow.";
    LegacyStringInSubject, "legacy-string-in-subject", Should, "RFC 5280 4.1.2.6 paragraphs 4 and 7",
        "A subject attribute is a `TeletexString`, `BMPString` or `UniversalString`.";
    LegacyStringInIssuer, "legacy-string-in-issuer", Should, "RFC 5280 4.1.2.4 paragraph 10 (grep)",
        "An issuer attribute is a `TeletexString`, `BMPString` or `UniversalString`.";
    MalformedExtension, "malformed-extension", Must, "RFC 5280 4.2 paragraph 2 and appendix A.2",
        "An extension, or the value inside it, does not decode.";
    CaSubjectEmpty, "ca-subject-empty", Must, "RFC 5280 4.1.2.6 paragraph 1",
        "A certificate with cA asserted has an empty subject.";
    EmptySubjectWithoutAltName, "empty-subject-without-alt-name", Must, "RFC 5280 4.1.2.6 paragraph 1 and 4.2.1.6 paragraph 3",
        "The subject is empty and there is no subjectAltName.";
    EmptySubjectAltNameNotCritical, "empty-subject-alt-name-not-critical", Must, "RFC 5280 4.1.2.6 paragraph 1 and 4.2.1.6 paragraph 3",
        "The subject is empty and the subjectAltName is not critical.";
    AltNameCriticalWithSubject, "alt-name-critical-with-subject", Should, "RFC 5280 4.2.1.6 paragraph 3",
        "The subject is not empty and the subjectAltName is critical.";
    AltNameEmptyName, "alt-name-empty-name", Must, "RFC 5280 4.2.1.6 paragraph 12",
        "A subjectAltName holds an empty rfc822Name, dNSName or uniformResourceIdentifier.";
    AltNameDnsSpace, "alt-name-dns-space", Must, "RFC 5280 4.2.1.6 paragraph 6",
        "A subjectAltName holds a dNSName that is a single space.";
    BasicConstraintsNotCritical, "basic-constraints-not-critical", Must, "RFC 5280 4.2.1.9 paragraph 4",
        "A CA certificate whose key signs certificates has basicConstraints that is not critical.";
    KeyCertSignWithoutCa, "key-cert-sign-without-ca", Must, "RFC 5280 4.2.1.3 paragraph 11 and 4.2.1.9 paragraph 2",
        "keyCertSign is asserted and basicConstraints does not assert cA.";
    PathLenWithoutCa, "path-len-without-ca", Must, "RFC 5280 4.2.1.9 paragraph 5",
        "pathLenConstraint is present and cA is not asserted.";
    PathLenWithoutKeyCertSign, "path-len-without-key-cert-sign", Must, "RFC 5280 4.2.1.9 paragraph 5",
        "pathLenConstraint is present and keyUsage does not assert keyCertSign (an absent keyUsage does not).";
    CaWithoutKeyUsage, "ca-without-key-usage", Must, "RFC 5280 4.2.1.3 paragraph 2",
        "A certificate with cA asserted has no keyUsage extension.";
    KeyUsageNotCritical, "key-usage-not-critical", Should, "RFC 5280 4.2.1.3 paragraph 2",
        "keyUsage is present and not critical.";
    CaWithoutSubjectKeyIdentifier, "ca-without-subject-key-identifier", Must, "RFC 5280 4.2.1.2 paragraph 2",
        "A certificate with cA asserted has no subjectKeyIdentifier.";
    EndEntityWithoutSubjectKeyIdentifier, "end-entity-without-subject-key-identifier", Should, "RFC 5280 4.2.1.2 paragraph 7",
        "A certificate without cA has no subjectKeyIdentifier.";
    MissingAuthorityKeyIdentifier, "missing-authority-key-identifier", Must, "RFC 5280 4.2.1.1 paragraph 2",
        "A certificate whose issuer differs from its subject has no authorityKeyIdentifier with a keyIdentifier.";
    AuthorityKeyIdentifierCritical, "authority-key-identifier-critical", Must, "RFC 5280 4.2.1.1 paragraph 5",
        "authorityKeyIdentifier is critical.";
    SubjectKeyIdentifierCritical, "subject-key-identifier-critical", Must, "RFC 5280 4.2.1.2 paragraph 10",
        "subjectKeyIdentifier is critical.";
    NameConstraintsNotCritical, "name-constraints-not-critical", Must, "RFC 5280 4.2.1.10 paragraph 3",
        "nameConstraints is not critical.";
    PolicyConstraintsNotCritical, "policy-constraints-not-critical", Must, "RFC 5280 4.2.1.11 paragraph 6",
        "policyConstraints is not critical.";
    InhibitAnyPolicyNotCritical, "inhibit-any-policy-not-critical", Must, "RFC 5280 4.2.1.14 paragraph 2",
        "inhibitAnyPolicy is not critical.";
    PolicyMappingsNotCritical, "policy-mappings-not-critical", Should, "RFC 5280 4.2.1.5 paragraph 5",
        "policyMappings is not critical.";
    SubjectDirectoryAttributesCritical, "subject-directory-attributes-critical", Must, "RFC 5280 4.2.1.8 paragraph 1",
        "subjectDirectoryAttributes is critical.";
    AuthorityInfoAccessCritical, "authority-info-access-critical", Must, "RFC 5280 4.2.2.1 paragraph 1",
        "authorityInfoAccess is critical.";
    SubjectInfoAccessCritical, "subject-info-access-critical", Must, "RFC 5280 4.2.2.2 paragraph 1",
        "subjectInfoAccess is critical.";
    CrlDistributionPointsCritical, "crl-distribution-points-critical", Should, "RFC 5280 4.2.1.13 paragraph 1",
        "cRLDistributionPoints is critical.";
    FreshestCrlCritical, "freshest-crl-critical", Must, "RFC 5280 4.2.1.15 paragraph 1",
        "freshestCRL is critical.";
    AnyExtendedKeyUsageCritical, "any-extended-key-usage-critical", Should, "RFC 5280 4.2.1.12 paragraph 8",
        "extKeyUsage is critical and lists anyExtendedKeyUsage.";
    NoRevAvailCritical, "no-rev-avail-critical", Must, "RFC 9608 2 paragraph 3",
        "noRevAvail is critical.";
    NoRevAvailInCa, "no-rev-avail-in-ca", Must, "RFC 9608 3 paragraphs 1 and 2",
        "noRevAvail is present in a certificate with cA asserted.";
    NoRevAvailWithRevocationInfo, "no-rev-avail-with-revocation-info", Must, "RFC 9608 3 paragraph 2",
        "noRevAvail is present beside cRLDistributionPoints, freshestCRL or an id-ad-ocsp access method.";
    SizeName, "size-ub-name", Must, "RFC 5280 A.1 paragraphs 28, 162 and 163",
        "An issuer or subject name, surname, givenName, initials or generationQualifier is empty or longer than ub-name (32768 characters).";
    SizeCommonName, "size-ub-common-name", Must, "RFC 5280 A.1 paragraphs 31, 162 and 163",
        "An issuer or subject commonName is empty or longer than ub-common-name (64 characters).";
    SizeLocalityName, "size-ub-locality-name", Must, "RFC 5280 A.1 paragraphs 34, 162 and 163",
        "An issuer or subject localityName is empty or longer than ub-locality-name (128 characters).";
    SizeStateName, "size-ub-state-name", Must, "RFC 5280 A.1 paragraphs 37, 162 and 163",
        "An issuer or subject stateOrProvinceName is empty or longer than ub-state-name (128 characters).";
    SizeOrganizationName, "size-ub-organization-name", Must, "RFC 5280 A.1 paragraphs 40, 162 and 163",
        "An issuer or subject organizationName is empty or longer than ub-organization-name (64 characters).";
    SizeOrganizationalUnitName, "size-ub-organizational-unit-name", Must, "RFC 5280 A.1 paragraphs 43, 162 and 163",
        "An issuer or subject organizationalUnitName is empty or longer than ub-organizational-unit-name (64 characters).";
    SizeTitle, "size-ub-title", Must, "RFC 5280 A.1 paragraphs 46, 162 and 163",
        "An issuer or subject title is empty or longer than ub-title (64 characters).";
    SizeSerialNumber, "size-ub-serial-number", Must, "RFC 5280 A.1 paragraphs 55, 162 and 163",
        "An issuer or subject serialNumber attribute is empty or longer than ub-serial-number (64 characters).";
    SizePseudonym, "size-ub-pseudonym", Must, "RFC 5280 A.1 paragraphs 58, 162 and 163",
        "An issuer or subject pseudonym is empty or longer than ub-pseudonym (128 characters).";
    SizeEmailAddress, "size-ub-emailaddress-length", Must, "RFC 5280 A.1 paragraphs 65, 162 and 163",
        "An issuer or subject emailAddress is empty or longer than ub-emailaddress-length (255 characters).";
    SizeCountryName, "size-country-name", Must, "RFC 5280 A.1 paragraph 52 (and ub-country-name-alpha-length, paragraph 163)",
        "An issuer or subject countryName is not exactly two characters.";
    KeyUsageNotMinimal, "key-usage-not-minimal", Must, "RFC 5280 4.1 paragraph 11 and A.2 (KeyUsage); X.690 11.2.2",
        "The keyUsage bit string keeps a trailing zero bit, which DER removes from a named bit list.";
    ReasonFlagsNotMinimal, "reason-flags-not-minimal", Must, "RFC 5280 4.1 paragraph 11 and A.2 (ReasonFlags); X.690 11.2.2",
        "A reasons bit string of cRLDistributionPoints or freshestCRL keeps a trailing zero bit, which DER removes from a named bit list.";
    PqPublicKeyInvalid, "pq-public-key-invalid", Must, "RFC 9881 2 and 4, RFC 9935 3 and 4, RFC 9909 3 and 5, RFC 9802 4 and 5",
        "The subject public key is a post-quantum key whose `AlgorithmIdentifier` carries parameters or whose key bits are not whole octets of the length (or the structure) its parameter set defines.";
    PqKeyUsageNoSignatureBit, "pq-key-usage-no-signature-bit", Must, "RFC 9881 5 paragraph 1, RFC 9909 6 paragraph 1, RFC 9802 6 paragraphs 1 and 2",
        "keyUsage is present in a certificate whose subject key is ML-DSA, SLH-DSA, HSS, XMSS or XMSS^MT and asserts none of the signature bits the algorithm requires one of.";
    PqKeyUsageForbiddenBit, "pq-key-usage-forbidden-bit", Must, "RFC 9881 5 paragraph 3, RFC 9909 6 paragraph 3, RFC 9802 6 paragraphs 1 and 2",
        "keyUsage asserts a bit that a certificate whose subject key is ML-DSA, SLH-DSA, HSS, XMSS or XMSS^MT must not assert (keyEncipherment, dataEncipherment, keyAgreement, encipherOnly, decipherOnly; for a hash-based end entity also keyCertSign).";
    MlKemKeyUsage, "ml-kem-key-usage", Must, "RFC 9935 5",
        "keyUsage is present in a certificate whose subject key is ML-KEM and asserts anything but keyEncipherment alone.";
    PqSignatureLength, "pq-signature-length", Must, "RFC 9881 Appendix B Table 2, RFC 9909 Appendix B Table 1",
        "The signatureValue of a certificate signed with ML-DSA or SLH-DSA is not whole octets of the length of the parameter set.";
}

const _: () = assert!(Finding::ALL.len() <= 64);

impl Finding {
    const fn bit(self) -> u64 {
        1u64 << (self as u32)
    }
}

/// The findings of one certificate: a set of [`Finding`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Findings(u64);

impl Findings {
    /// True when nothing was found.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.0 == 0
    }

    /// How many findings there are.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.0.count_ones() as usize
    }

    /// True when `finding` is in the set.
    #[must_use]
    pub const fn contains(&self, finding: Finding) -> bool {
        self.0 & finding.bit() != 0
    }

    /// The findings, in the order of [`Finding::ALL`].
    #[must_use]
    pub const fn iter(&self) -> FindingsIter {
        FindingsIter {
            bits: self.0,
            next: 0,
        }
    }

    const fn insert(&mut self, finding: Finding) {
        self.0 |= finding.bit();
    }
}

impl IntoIterator for &Findings {
    type Item = Finding;
    type IntoIter = FindingsIter;

    fn into_iter(self) -> FindingsIter {
        self.iter()
    }
}

/// Iterator of [`Finding`] over a [`Findings`].
#[derive(Clone, Debug)]
pub struct FindingsIter {
    bits: u64,
    next: usize,
}

impl Iterator for FindingsIter {
    type Item = Finding;

    fn next(&mut self) -> Option<Finding> {
        while let Some(&finding) = Finding::ALL.get(self.next) {
            self.next += 1;
            if self.bits & finding.bit() != 0 {
                return Some(finding);
            }
        }
        None
    }
}

/// Lint `cert` under [`Policy::STRICT`]. See [`lint_with`].
#[must_use]
pub fn lint(cert: &Certificate<'_>) -> Findings {
    lint_with(cert, &Policy::STRICT)
}

/// Lint `cert`, decoding its extensions under `policy` (use the policy the certificate was read with).
///
/// Every rule is a check of the certificate against the profile of a conforming CA; none of them is a statement
/// about whether the certificate can be trusted. The function does not fail and does not allocate.
#[must_use]
pub fn lint_with(cert: &Certificate<'_>, policy: &Policy) -> Findings {
    let mut out = Findings::default();
    serial(cert, &mut out);
    if cert.tbs.issuer_unique_id.is_some() || cert.tbs.subject_unique_id.is_some() {
        out.insert(Finding::UniqueIdentifiersPresent);
    }
    let validity = cert.tbs.validity;
    if !validity.not_before.uses_profile_alternative()
        || !validity.not_after.uses_profile_alternative()
    {
        out.insert(Finding::ValidityTimeEncoding);
    }
    if SignatureAlgorithm::from_identifier(cert.tbs.signature).is_err() {
        out.insert(Finding::SignatureAlgorithmParameters);
    }
    if has_legacy_string(cert.tbs.subject) {
        out.insert(Finding::LegacyStringInSubject);
    }
    if has_legacy_string(cert.tbs.issuer) {
        out.insert(Finding::LegacyStringInIssuer);
    }
    sizes(cert.tbs.subject, &mut out);
    sizes(cert.tbs.issuer, &mut out);
    criticality(cert, policy, &mut out);
    structure(cert, policy, &mut out);
    out
}

/// RFC 5280 4.1.2.2: positive, at most 20 octets. The count is of the contents octets of the `INTEGER` as
/// encoded, so a 20-octet value whose top bit is set (one leading zero octet) is 21 and is reported.
fn serial(cert: &Certificate<'_>, out: &mut Findings) {
    let serial = cert.tbs.serial_number;
    if serial.len() > 20 {
        out.insert(Finding::SerialTooLong);
    }
    let negative = serial.first().is_some_and(|b| b & 0x80 != 0);
    if negative || serial == [0] {
        out.insert(Finding::SerialNotPositive);
    }
}

/// The attribute types of RFC 5280 A.1 that carry a `SIZE` constraint: the arcs, the finding and the smallest and
/// largest number of characters. Every one is `SIZE (1..ub)`, except `X520countryName`, which is `SIZE (2)`.
const SIZES: &[(&[u64], Finding, usize, usize)] = &[
    (oids::AT_NAME, Finding::SizeName, 1, 32768),
    (oids::AT_SURNAME, Finding::SizeName, 1, 32768),
    (oids::AT_GIVEN_NAME, Finding::SizeName, 1, 32768),
    (oids::AT_INITIALS, Finding::SizeName, 1, 32768),
    (oids::AT_GENERATION_QUALIFIER, Finding::SizeName, 1, 32768),
    (oids::AT_COMMON_NAME, Finding::SizeCommonName, 1, 64),
    (oids::AT_LOCALITY_NAME, Finding::SizeLocalityName, 1, 128),
    (
        oids::AT_STATE_OR_PROVINCE_NAME,
        Finding::SizeStateName,
        1,
        128,
    ),
    (
        oids::AT_ORGANIZATION_NAME,
        Finding::SizeOrganizationName,
        1,
        64,
    ),
    (
        oids::AT_ORGANIZATIONAL_UNIT_NAME,
        Finding::SizeOrganizationalUnitName,
        1,
        64,
    ),
    (oids::AT_TITLE, Finding::SizeTitle, 1, 64),
    (oids::AT_SERIAL_NUMBER, Finding::SizeSerialNumber, 1, 64),
    (oids::AT_PSEUDONYM, Finding::SizePseudonym, 1, 128),
    (oids::EMAIL_ADDRESS, Finding::SizeEmailAddress, 1, 255),
    (oids::AT_COUNTRY_NAME, Finding::SizeCountryName, 2, 2),
];

/// The length of a string value in characters (A.1 paragraph 164: bounds "are measured in characters"), or `None`
/// when it cannot be told: a value that is not a string or breaks its alphabet, a `BMPString` or `UniversalString`
/// that is not a whole number of characters, and a non-empty `TeletexString`, whose octets are not characters (the
/// mapping is local, RFC 5280 8 paragraph 22, `docs/notes/names.md`) so no count is made of it. An empty
/// `TeletexString` has no character either way.
fn characters(value: AttributeValue<'_>) -> Option<usize> {
    match value {
        AttributeValue::Utf8(s) => Some(s.chars().count()),
        AttributeValue::Printable(s) | AttributeValue::Ia5(s) | AttributeValue::Numeric(s) => {
            Some(s.len())
        }
        AttributeValue::Bmp(b) => (b.len() % 2 == 0).then_some(b.len() / 2),
        AttributeValue::Universal(b) => (b.len() % 4 == 0).then_some(b.len() / 4),
        AttributeValue::Teletex(b) => b.is_empty().then_some(0),
        AttributeValue::Other(_) => None,
    }
}

/// RFC 5280 A.1: the `SIZE` constraints of the attribute types of a name, which the module says "MUST be regarded
/// as mandatory" (paragraph 162).
fn sizes(name: Name<'_>, out: &mut Findings) {
    for rdn in name.rdns() {
        for attribute in rdn.attributes() {
            let Some(&(_, finding, min, max)) = SIZES
                .iter()
                .find(|(arcs, ..)| oids::is(&attribute.oid, arcs))
            else {
                continue;
            };
            let Some(length) = attribute.typed_value().ok().and_then(characters) else {
                continue;
            };
            if length < min || length > max {
                out.insert(finding);
            }
        }
    }
}

/// True when `content` (the contents octets of a primitive `BIT STRING`) is a well-formed value that keeps a
/// trailing zero bit: the value DER shortens when the type has a `NamedBitList` (X.690 11.2.2). A value that does
/// not decode, or whose unused bits are not zero, is some other fault and is not reported here.
fn named_bits_not_minimal(content: &[u8]) -> bool {
    BitString::decode(content, Mode::Der, false)
        .is_ok_and(|b| named_bit_list_len(b.data(), b.bit_len()) < b.bit_len())
}

/// `keyUsage` is a `KeyUsage ::= BIT STRING { ... }` named bit list.
fn key_usage_not_minimal(ext: &ParsedExtension<'_>, policy: &Policy) -> bool {
    parse_exact(ext.value, &policy.limits).is_ok_and(|tlv| {
        is_universal(&tlv, BIT_STRING, false) && named_bits_not_minimal(tlv.content())
    })
}

/// A `reasons [1] ReasonFlags` of any `DistributionPoint` of a `cRLDistributionPoints` or `freshestCRL` value
/// keeps a trailing zero bit. The walk stops at the first element that does not parse.
fn reasons_not_minimal(ext: &ParsedExtension<'_>, policy: &Policy) -> bool {
    let Ok(list) = parse_exact(ext.value, &policy.limits) else {
        return false;
    };
    if !is_sequence(&list) {
        return false;
    }
    kids(&list)
        .map_while(Result::ok)
        .filter(is_sequence)
        .any(|point| {
            kids(&point)
                .map_while(Result::ok)
                .any(|f| is_context(&f, 1, false) && named_bits_not_minimal(f.content()))
        })
}

fn has_legacy_string(name: Name<'_>) -> bool {
    name.rdns().any(|rdn| {
        rdn.attributes().any(|a| {
            matches!(
                a.typed_value(),
                Ok(AttributeValue::Teletex(_)
                    | AttributeValue::Bmp(_)
                    | AttributeValue::Universal(_))
            )
        })
    })
}

/// Extensions whose criticality the profile fixes: the finding and whether the rule wants `critical` set.
const CRITICALITY: &[(&[u64], Finding, bool)] = &[
    (
        oids::AUTHORITY_KEY_IDENTIFIER,
        Finding::AuthorityKeyIdentifierCritical,
        false,
    ),
    (
        oids::SUBJECT_KEY_IDENTIFIER,
        Finding::SubjectKeyIdentifierCritical,
        false,
    ),
    (
        oids::NAME_CONSTRAINTS,
        Finding::NameConstraintsNotCritical,
        true,
    ),
    (
        oids::POLICY_CONSTRAINTS,
        Finding::PolicyConstraintsNotCritical,
        true,
    ),
    (
        oids::INHIBIT_ANY_POLICY,
        Finding::InhibitAnyPolicyNotCritical,
        true,
    ),
    (
        oids::POLICY_MAPPINGS,
        Finding::PolicyMappingsNotCritical,
        true,
    ),
    (
        oids::SUBJECT_DIRECTORY_ATTRIBUTES,
        Finding::SubjectDirectoryAttributesCritical,
        false,
    ),
    (
        oids::AUTHORITY_INFO_ACCESS,
        Finding::AuthorityInfoAccessCritical,
        false,
    ),
    (
        oids::SUBJECT_INFO_ACCESS,
        Finding::SubjectInfoAccessCritical,
        false,
    ),
    (
        oids::CRL_DISTRIBUTION_POINTS,
        Finding::CrlDistributionPointsCritical,
        false,
    ),
    (oids::FRESHEST_CRL, Finding::FreshestCrlCritical, false),
    (oids::NO_REV_AVAIL, Finding::NoRevAvailCritical, false),
];

/// The criticality table, the any-purpose rule and the extensions that do not decode.
fn criticality(cert: &Certificate<'_>, policy: &Policy, out: &mut Findings) {
    for extension in &cert.tbs.extensions {
        let Extension::Parsed(ext) = extension else {
            out.insert(Finding::MalformedExtension);
            continue;
        };
        for (arcs, finding, wants_critical) in CRITICALITY {
            if oids::is(&ext.oid, arcs) && ext.critical != *wants_critical {
                out.insert(*finding);
            }
        }
        if oids::is(&ext.oid, oids::KEY_USAGE) && key_usage_not_minimal(&ext, policy) {
            out.insert(Finding::KeyUsageNotMinimal);
        }
        if (oids::is(&ext.oid, oids::CRL_DISTRIBUTION_POINTS)
            || oids::is(&ext.oid, oids::FRESHEST_CRL))
            && reasons_not_minimal(&ext, policy)
        {
            out.insert(Finding::ReasonFlagsNotMinimal);
        }
        match ext.decode(policy) {
            Err(_) => out.insert(Finding::MalformedExtension),
            Ok(Decoded::ExtendedKeyUsage(eku)) if ext.critical => {
                if eku
                    .iter()
                    .any(|purpose| oids::is(&purpose, oids::ANY_EXTENDED_KEY_USAGE))
                {
                    out.insert(Finding::AnyExtendedKeyUsageCritical);
                }
            }
            Ok(_) => {}
        }
    }
}

/// The decoded value of the extension with these arcs and its critical flag, `None` when absent or malformed.
fn decoded<'a>(
    cert: &Certificate<'a>,
    policy: &Policy,
    arcs: &[u64],
) -> Option<(Decoded<'a>, bool)> {
    let ext: ParsedExtension<'a> = cert.tbs.extensions.find(arcs)?;
    Some((ext.decode(policy).ok()?, ext.critical))
}

/// Rules that read two or more fields together.
fn structure(cert: &Certificate<'_>, policy: &Policy, out: &mut Findings) {
    let subject_empty = cert.tbs.subject.is_empty();
    let bc: Option<(BasicConstraints, bool)> = match decoded(cert, policy, oids::BASIC_CONSTRAINTS)
    {
        Some((Decoded::BasicConstraints(b), critical)) => Some((b, critical)),
        _ => None,
    };
    let ku: Option<(KeyUsage<'_>, bool)> = match decoded(cert, policy, oids::KEY_USAGE) {
        Some((Decoded::KeyUsage(k), critical)) => Some((k, critical)),
        _ => None,
    };
    let ca = bc.is_some_and(|(b, _)| b.ca);
    let key_cert_sign = ku.is_some_and(|(k, _)| k.has(KeyUsageBit::KeyCertSign));

    if ca && subject_empty {
        out.insert(Finding::CaSubjectEmpty);
    }
    if let Some((_, critical)) = bc {
        if ca && !critical && (ku.is_none() || key_cert_sign) {
            out.insert(Finding::BasicConstraintsNotCritical);
        }
    }
    if key_cert_sign && !ca {
        out.insert(Finding::KeyCertSignWithoutCa);
    }
    if bc.is_some_and(|(b, _)| b.path_len_constraint.is_some()) {
        if !ca {
            out.insert(Finding::PathLenWithoutCa);
        } else if !key_cert_sign {
            out.insert(Finding::PathLenWithoutKeyCertSign);
        }
    }
    if ca && ku.is_none() {
        out.insert(Finding::CaWithoutKeyUsage);
    }
    if ku.is_some_and(|(_, critical)| !critical) {
        out.insert(Finding::KeyUsageNotCritical);
    }

    let ski_present = cert
        .tbs
        .extensions
        .find(oids::SUBJECT_KEY_IDENTIFIER)
        .is_some();
    if !ski_present {
        out.insert(if ca {
            Finding::CaWithoutSubjectKeyIdentifier
        } else {
            Finding::EndEntityWithoutSubjectKeyIdentifier
        });
    }

    // "Self-signed" is the signature being made with the certificate's own key, which a lint cannot check;
    // identical issuer and subject encodings (a self-issued certificate) stand in for it.
    let self_issued = cert.tbs.issuer.content() == cert.tbs.subject.content();
    let key_identifier = match decoded(cert, policy, oids::AUTHORITY_KEY_IDENTIFIER) {
        Some((
            Decoded::AuthorityKeyIdentifier(AuthorityKeyIdentifier { key_identifier, .. }),
            _,
        )) => key_identifier,
        _ => None,
    };
    if !self_issued && key_identifier.is_none() {
        out.insert(Finding::MissingAuthorityKeyIdentifier);
    }

    alt_name(cert, policy, subject_empty, out);
    no_rev_avail(cert, policy, ca, out);
    post_quantum(cert, ca, ku.map(|(k, _)| k), out);
}

/// The rules of the post-quantum algorithm RFCs: the subject key's encoding (RFC 9881 2 and 4, RFC 9935 3 and 4,
/// RFC 9909 3 and 5, RFC 9802 4 and 5), the `keyUsage` bits it allows (RFC 9881 5, RFC 9935 5, RFC 9909 6, RFC 9802 6)
/// and the length of the signature of a fixed-size scheme (RFC 9881 Appendix B, RFC 9909 Appendix B).
fn post_quantum(cert: &Certificate<'_>, ca: bool, usage: Option<KeyUsage<'_>>, out: &mut Findings) {
    let spki = cert.tbs.spki;
    if let Some(algorithm) = PqAlgorithm::from_oid(&spki.algorithm.oid) {
        if spki.pq_public_key().is_err() {
            out.insert(Finding::PqPublicKeyInvalid);
        }
        if let Some(usage) = usage {
            let verdict = algorithm.key_usage_verdict(&usage, ca);
            if matches!(algorithm, PqAlgorithm::MlKem(_)) {
                if !verdict.is_ok() {
                    out.insert(Finding::MlKemKeyUsage);
                }
            } else {
                if verdict.missing_required {
                    out.insert(Finding::PqKeyUsageNoSignatureBit);
                }
                if verdict.forbidden.is_some() {
                    out.insert(Finding::PqKeyUsageForbiddenBit);
                }
            }
        }
    }
    let signature = cert.signature_value;
    if PqAlgorithm::from_oid(&cert.signature_algorithm.oid)
        .and_then(PqAlgorithm::signature_octets)
        .is_some_and(|expected| signature.unused_bits() != 0 || signature.data().len() != expected)
    {
        out.insert(Finding::PqSignatureLength);
    }
}

/// RFC 9608 3: a certificate that says no revocation information exists is not a CA and points to none.
fn no_rev_avail(cert: &Certificate<'_>, policy: &Policy, ca: bool, out: &mut Findings) {
    let extensions = &cert.tbs.extensions;
    if extensions.find(oids::NO_REV_AVAIL).is_none() {
        return;
    }
    if ca {
        out.insert(Finding::NoRevAvailInCa);
    }
    let ocsp = match decoded(cert, policy, oids::AUTHORITY_INFO_ACCESS) {
        Some((Decoded::AuthorityInfoAccess(aia), _)) => aia
            .iter()
            .any(|d| oids::is(&d.access_method, oids::AD_OCSP)),
        _ => false,
    };
    if ocsp
        || extensions.find(oids::CRL_DISTRIBUTION_POINTS).is_some()
        || extensions.find(oids::FRESHEST_CRL).is_some()
    {
        out.insert(Finding::NoRevAvailWithRevocationInfo);
    }
}

fn alt_name(cert: &Certificate<'_>, policy: &Policy, subject_empty: bool, out: &mut Findings) {
    let san = cert.tbs.extensions.find(oids::SUBJECT_ALT_NAME);
    match san {
        None if subject_empty => out.insert(Finding::EmptySubjectWithoutAltName),
        Some(ext) if subject_empty && !ext.critical => {
            out.insert(Finding::EmptySubjectAltNameNotCritical);
        }
        Some(ext) if !subject_empty && ext.critical => {
            out.insert(Finding::AltNameCriticalWithSubject);
        }
        _ => {}
    }
    let Some(ext) = san else { return };
    let Ok(names) = GeneralNames::decode(ext.value, policy) else {
        return;
    };
    for name in &names {
        match name {
            GeneralName::Rfc822Name("") | GeneralName::DnsName("") | GeneralName::Uri("") => {
                out.insert(Finding::AltNameEmptyName);
            }
            GeneralName::DnsName(" ") => out.insert(Finding::AltNameDnsSpace),
            _ => {}
        }
    }
}
