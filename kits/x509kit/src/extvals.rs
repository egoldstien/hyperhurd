//! Typed extension values. RFC 5280 4.2.1 and A.2 (`PKIX1Implicit88`).
//!
//! Each decoder takes the DER encoding of `extnValue`'s contents ([`ParsedExtension::value`]) and checks the
//! structure the ASN.1 module gives: tags, `DEFAULT` components absent when equal to the default (X.690 11.5),
//! `SIZE (1..MAX)` lists non-empty, `INTEGER (0..MAX)` non-negative, string alphabets, and the order of optional
//! components. It does not apply the profile's rules about which extensions a certificate must carry, whether an
//! extension may be critical, or what a value means to a path (those are checks a validator makes).
//!
//! [`ParsedExtension::value`]: crate::ParsedExtension::value

use berkit::Mode;
use berkit::bitstring::BitString;
use berkit::oid::ObjectIdentifier;
use berkit::tlv::Tlv;

use crate::der::{
    BIT_STRING, BOOLEAN, LOOSE, OBJECT_IDENTIFIER, finished, inside, is_context, is_sequence,
    is_universal, kids, parent_end, parse_exact, pull, take, unexpected, unsigned,
};
use crate::error::{Error, StructureKind};
use crate::general_name::{GeneralName, GeneralNames, Place, general_name};
use crate::name::{Rdn, rdn_body};
use crate::policy::Policy;

fn sequence<'a>(value: &'a [u8], policy: &Policy) -> Result<Tlv<'a>, Error> {
    let tlv = parse_exact(value, &policy.limits)?;
    if is_sequence(&tlv) {
        Ok(tlv)
    } else {
        Err(unexpected(&tlv))
    }
}

/// A `SEQUENCE SIZE (1..MAX) OF` whose every element satisfies `check`.
fn non_empty_sequence_of<'a>(
    value: &'a [u8],
    policy: &Policy,
    mut check: impl FnMut(&Tlv<'a>) -> Result<(), Error>,
) -> Result<Tlv<'a>, Error> {
    let seq = sequence(value, policy)?;
    let mut count = 0usize;
    for child in kids(&seq) {
        check(&child?)?;
        count += 1;
    }
    if count == 0 {
        return Err(Error::structure(StructureKind::EmptySequence, seq.offset()));
    }
    Ok(seq)
}

fn oid_of<'a>(field: &Tlv<'a>) -> Result<ObjectIdentifier<'a>, Error> {
    if !is_universal(field, OBJECT_IDENTIFIER, false) {
        return Err(unexpected(field));
    }
    ObjectIdentifier::decode(field.content(), Mode::Der).map_err(|e| inside(e, field))
}

/// An iterator over validated elements, each parsed again by `parse` on the way out.
#[derive(Clone, Debug)]
pub struct Items<'a, T> {
    rest: &'a [u8],
    parse: fn(&Tlv<'a>) -> Option<T>,
}

impl<T> Iterator for Items<'_, T> {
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

macro_rules! into_iter {
    ($ty:ident, $item:ty) => {
        impl<'a> IntoIterator for &$ty<'a> {
            type Item = $item;
            type IntoIter = Items<'a, $item>;

            fn into_iter(self) -> Self::IntoIter {
                self.iter()
            }
        }
    };
}

/// `BasicConstraints`. RFC 5280 4.2.1.9.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BasicConstraints {
    /// `cA`. `FALSE` when the component is absent; an encoded `FALSE` is refused (X.690 11.5).
    pub ca: bool,
    /// `pathLenConstraint`. `None` when absent: no limit.
    pub path_len_constraint: Option<u64>,
}

impl BasicConstraints {
    /// Decode the value of `basicConstraints`.
    ///
    /// # Errors
    /// Not `SEQUENCE { BOOLEAN DEFAULT FALSE, INTEGER (0..MAX) OPTIONAL }` in DER.
    pub fn decode(value: &[u8], policy: &Policy) -> Result<Self, Error> {
        let seq = sequence(value, policy)?;
        let mut it = kids(&seq);
        let mut next = pull(&mut it)?;
        let mut ca = false;
        if let Some(f) = next.filter(|f| is_universal(f, BOOLEAN, false)) {
            ca = berkit::boolean::decode(f.content(), Mode::Der).map_err(|e| inside(e, &f))?;
            if !ca {
                return Err(Error::structure(StructureKind::DefaultEncoded, f.offset()));
            }
            next = pull(&mut it)?;
        }
        let mut path_len_constraint = None;
        if let Some(f) = next {
            path_len_constraint = Some(unsigned(&f)?);
            finished(&mut it)?;
        }
        Ok(Self {
            ca,
            path_len_constraint,
        })
    }
}

/// The named bits of `KeyUsage`. RFC 5280 4.2.1.3 (the bit numbers are the module's).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KeyUsageBit {
    /// `digitalSignature (0)`.
    DigitalSignature = 0,
    /// `nonRepudiation (1)`, renamed `contentCommitment` in recent X.509.
    NonRepudiation = 1,
    /// `keyEncipherment (2)`.
    KeyEncipherment = 2,
    /// `dataEncipherment (3)`.
    DataEncipherment = 3,
    /// `keyAgreement (4)`.
    KeyAgreement = 4,
    /// `keyCertSign (5)`.
    KeyCertSign = 5,
    /// `cRLSign (6)`.
    CrlSign = 6,
    /// `encipherOnly (7)`.
    EncipherOnly = 7,
    /// `decipherOnly (8)`.
    DecipherOnly = 8,
}

/// `KeyUsage`: a named bit list with at least one bit set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyUsage<'a> {
    bits: BitString<'a>,
}

impl<'a> KeyUsage<'a> {
    /// Decode the value of `keyUsage`.
    ///
    /// # Errors
    /// Not a primitive `BIT STRING` in the DER form of a named bit list (no trailing zero bit, X.690 11.2.2), or
    /// no bit is set.
    pub fn decode(value: &'a [u8], policy: &Policy) -> Result<Self, Error> {
        let tlv = parse_exact(value, &policy.limits)?;
        if !is_universal(&tlv, BIT_STRING, false) {
            return Err(unexpected(&tlv));
        }
        let bits =
            BitString::decode(tlv.content(), Mode::Der, true).map_err(|e| inside(e, &tlv))?;
        if !bits.bits().any(|b| b) {
            return Err(Error::structure(StructureKind::KeyUsageEmpty, tlv.offset()));
        }
        Ok(Self { bits })
    }

    /// True when the named bit is set.
    #[must_use]
    pub fn has(&self, bit: KeyUsageBit) -> bool {
        self.bits.bit(bit as usize) == Some(true)
    }

    /// The underlying bit string, for bits beyond the nine named ones.
    #[must_use]
    pub const fn bits(&self) -> BitString<'a> {
        self.bits
    }
}

/// `ExtKeyUsageSyntax`: a non-empty sequence of key purpose object identifiers. RFC 5280 4.2.1.12.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExtendedKeyUsage<'a> {
    content: &'a [u8],
}

impl<'a> ExtendedKeyUsage<'a> {
    /// Decode the value of `extKeyUsage`.
    ///
    /// # Errors
    /// Not a non-empty `SEQUENCE OF OBJECT IDENTIFIER`.
    pub fn decode(value: &'a [u8], policy: &Policy) -> Result<Self, Error> {
        let seq = non_empty_sequence_of(value, policy, |f| oid_of(f).map(|_| ()))?;
        Ok(Self {
            content: seq.content(),
        })
    }

    /// The purposes, in the order encoded.
    #[must_use]
    pub fn iter(&self) -> Items<'a, ObjectIdentifier<'a>> {
        Items {
            rest: self.content,
            parse: |t| oid_of(t).ok(),
        }
    }
}

/// `AuthorityKeyIdentifier`. RFC 5280 4.2.1.1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuthorityKeyIdentifier<'a> {
    /// `keyIdentifier [0]`.
    pub key_identifier: Option<&'a [u8]>,
    /// `authorityCertIssuer [1]`.
    pub authority_cert_issuer: Option<GeneralNames<'a>>,
    /// `authorityCertSerialNumber [2]`: the contents of the `INTEGER`.
    pub authority_cert_serial_number: Option<&'a [u8]>,
}

impl<'a> AuthorityKeyIdentifier<'a> {
    /// Decode the value of `authorityKeyIdentifier`.
    ///
    /// # Errors
    /// The components are not in the module's order with the module's tags, or exactly one of issuer and serial
    /// number is present (the module's comment says both or neither).
    pub fn decode(value: &'a [u8], policy: &Policy) -> Result<Self, Error> {
        let seq = sequence(value, policy)?;
        let mut it = kids(&seq);
        let mut next = pull(&mut it)?;
        let mut out = Self {
            key_identifier: None,
            authority_cert_issuer: None,
            authority_cert_serial_number: None,
        };
        if let Some(f) = next.filter(|f| is_context(f, 0, false)) {
            out.key_identifier = Some(f.content());
            next = pull(&mut it)?;
        }
        if let Some(f) = next.filter(|f| is_context(f, 1, true)) {
            out.authority_cert_issuer = Some(GeneralNames::from_content(&f, Place::Name, policy)?);
            next = pull(&mut it)?;
        }
        if let Some(f) = next.filter(|f| is_context(f, 2, false)) {
            berkit::integer::decode(f.content(), Mode::Der).map_err(|e| inside(e, &f))?;
            out.authority_cert_serial_number = Some(f.content());
            next = pull(&mut it)?;
        }
        if let Some(extra) = next {
            return Err(unexpected(&extra));
        }
        if out.authority_cert_issuer.is_some() != out.authority_cert_serial_number.is_some() {
            return Err(Error::structure(
                StructureKind::AuthorityKeyIdentifierPairing,
                seq.offset(),
            ));
        }
        Ok(out)
    }
}

/// One `GeneralSubtree`. RFC 5280 4.2.1.10.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GeneralSubtree<'a> {
    /// `base`. An `iPAddress` here is an address and a mask (8 or 32 octets).
    pub base: GeneralName<'a>,
    /// `minimum [0]`, 0 when absent; an encoded 0 is refused (X.690 11.5).
    pub minimum: u64,
    /// `maximum [1]`.
    pub maximum: Option<u64>,
}

fn subtree<'a>(field: &Tlv<'a>, policy: &Policy) -> Result<GeneralSubtree<'a>, Error> {
    if !is_sequence(field) {
        return Err(unexpected(field));
    }
    let mut it = kids(field);
    let base = general_name(
        &take(&mut it, parent_end(field))?,
        Place::Constraint,
        policy,
    )?;
    let mut next = pull(&mut it)?;
    let mut minimum = 0;
    let mut maximum = None;
    if let Some(f) = next.filter(|f| is_context(f, 0, false)) {
        minimum = implicit_unsigned(&f)?;
        if minimum == 0 {
            return Err(Error::structure(StructureKind::DefaultEncoded, f.offset()));
        }
        next = pull(&mut it)?;
    }
    if let Some(f) = next.filter(|f| is_context(f, 1, false)) {
        maximum = Some(implicit_unsigned(&f)?);
        next = pull(&mut it)?;
    }
    if let Some(extra) = next {
        return Err(unexpected(&extra));
    }
    Ok(GeneralSubtree {
        base,
        minimum,
        maximum,
    })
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

/// `GeneralSubtrees`: a non-empty sequence of [`GeneralSubtree`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GeneralSubtrees<'a> {
    content: &'a [u8],
}

impl<'a> GeneralSubtrees<'a> {
    fn from_tagged(field: &Tlv<'a>, policy: &Policy) -> Result<Self, Error> {
        let mut count = 0usize;
        for child in kids(field) {
            subtree(&child?, policy)?;
            count += 1;
        }
        if count == 0 {
            return Err(Error::structure(
                StructureKind::EmptySequence,
                field.offset(),
            ));
        }
        Ok(Self {
            content: field.content(),
        })
    }

    /// The subtrees, in the order encoded.
    #[must_use]
    pub fn iter(&self) -> Items<'a, GeneralSubtree<'a>> {
        Items {
            rest: self.content,
            parse: |t| subtree(t, &Policy::LENIENT).ok(),
        }
    }
}

/// `NameConstraints`: structure only; matching a name against a subtree is a validator's work.
/// RFC 5280 4.2.1.10.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NameConstraints<'a> {
    /// `permittedSubtrees [0]`.
    pub permitted: Option<GeneralSubtrees<'a>>,
    /// `excludedSubtrees [1]`.
    pub excluded: Option<GeneralSubtrees<'a>>,
}

impl<'a> NameConstraints<'a> {
    /// Decode the value of `nameConstraints`.
    ///
    /// # Errors
    /// Malformed, or neither subtree list is present (RFC 5280 4.2.1.10 paragraph 3).
    pub fn decode(value: &'a [u8], policy: &Policy) -> Result<Self, Error> {
        let seq = sequence(value, policy)?;
        let mut it = kids(&seq);
        let mut next = pull(&mut it)?;
        let mut out = Self {
            permitted: None,
            excluded: None,
        };
        if let Some(f) = next.filter(|f| is_context(f, 0, true)) {
            out.permitted = Some(GeneralSubtrees::from_tagged(&f, policy)?);
            next = pull(&mut it)?;
        }
        if let Some(f) = next.filter(|f| is_context(f, 1, true)) {
            out.excluded = Some(GeneralSubtrees::from_tagged(&f, policy)?);
            next = pull(&mut it)?;
        }
        if let Some(extra) = next {
            return Err(unexpected(&extra));
        }
        if out.permitted.is_none() && out.excluded.is_none() {
            return Err(Error::structure(
                StructureKind::NothingPresent,
                seq.offset(),
            ));
        }
        Ok(out)
    }
}

/// One `PolicyQualifierInfo`. Structure only: the qualifier is not decoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PolicyQualifierInfo<'a> {
    /// `policyQualifierId`.
    pub id: ObjectIdentifier<'a>,
    /// The complete encoding of `qualifier`.
    pub qualifier: &'a [u8],
}

fn qualifier_info<'a>(field: &Tlv<'a>) -> Result<PolicyQualifierInfo<'a>, Error> {
    if !is_sequence(field) {
        return Err(unexpected(field));
    }
    let mut it = kids(field);
    let id = oid_of(&take(&mut it, parent_end(field))?)?;
    let q = take(&mut it, parent_end(field))?;
    finished(&mut it)?;
    Ok(PolicyQualifierInfo {
        id,
        qualifier: q.encoding(),
    })
}

/// One `PolicyInformation`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PolicyInformation<'a> {
    /// `policyIdentifier`.
    pub policy_identifier: ObjectIdentifier<'a>,
    content: Option<&'a [u8]>,
}

impl<'a> PolicyInformation<'a> {
    /// The qualifiers, empty when `policyQualifiers` is absent.
    #[must_use]
    pub fn qualifiers(&self) -> Items<'a, PolicyQualifierInfo<'a>> {
        Items {
            rest: self.content.unwrap_or(&[]),
            parse: |t| qualifier_info(t).ok(),
        }
    }
}

fn policy_information<'a>(field: &Tlv<'a>) -> Result<PolicyInformation<'a>, Error> {
    if !is_sequence(field) {
        return Err(unexpected(field));
    }
    let mut it = kids(field);
    let policy_identifier = oid_of(&take(&mut it, parent_end(field))?)?;
    let mut content = None;
    if let Some(q) = pull(&mut it)? {
        if !is_sequence(&q) {
            return Err(unexpected(&q));
        }
        let mut count = 0usize;
        for child in kids(&q) {
            qualifier_info(&child?)?;
            count += 1;
        }
        if count == 0 {
            return Err(Error::structure(StructureKind::EmptySequence, q.offset()));
        }
        finished(&mut it)?;
        content = Some(q.content());
    }
    Ok(PolicyInformation {
        policy_identifier,
        content,
    })
}

/// `CertificatePolicies`: structure only. RFC 5280 4.2.1.4.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CertificatePolicies<'a> {
    content: &'a [u8],
}

impl<'a> CertificatePolicies<'a> {
    /// Decode the value of `certificatePolicies`.
    ///
    /// # Errors
    /// Not a non-empty `SEQUENCE OF PolicyInformation`.
    pub fn decode(value: &'a [u8], policy: &Policy) -> Result<Self, Error> {
        let seq = non_empty_sequence_of(value, policy, |f| policy_information(f).map(|_| ()))?;
        Ok(Self {
            content: seq.content(),
        })
    }

    /// The policies, in the order encoded.
    #[must_use]
    pub fn iter(&self) -> Items<'a, PolicyInformation<'a>> {
        Items {
            rest: self.content,
            parse: |t| policy_information(t).ok(),
        }
    }
}

/// `DistributionPointName`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum DistributionPointName<'a> {
    /// `fullName [0]`.
    FullName(GeneralNames<'a>),
    /// `nameRelativeToCRLIssuer [1]`.
    NameRelativeToCrlIssuer(Rdn<'a>),
}

/// One `DistributionPoint`. RFC 5280 4.2.1.13.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DistributionPoint<'a> {
    /// `distributionPoint [0]`.
    pub distribution_point: Option<DistributionPointName<'a>>,
    /// `reasons [1]`.
    pub reasons: Option<BitString<'a>>,
    /// `cRLIssuer [2]`.
    pub crl_issuer: Option<GeneralNames<'a>>,
}

fn distribution_point<'a>(
    field: &Tlv<'a>,
    policy: &Policy,
) -> Result<DistributionPoint<'a>, Error> {
    if !is_sequence(field) {
        return Err(unexpected(field));
    }
    let mut it = kids(field);
    let mut next = pull(&mut it)?;
    let mut out = DistributionPoint {
        distribution_point: None,
        reasons: None,
        crl_issuer: None,
    };
    if let Some(f) = next.filter(|f| is_context(f, 0, true)) {
        // `DistributionPointName` is a CHOICE: the `[0]` is explicit and wraps the chosen alternative.
        let mut inner = kids(&f);
        let alt = take(&mut inner, parent_end(&f))?;
        finished(&mut inner)?;
        out.distribution_point = Some(if is_context(&alt, 0, true) {
            DistributionPointName::FullName(GeneralNames::from_content(&alt, Place::Name, policy)?)
        } else if is_context(&alt, 1, true) {
            rdn_body(&alt, policy)?;
            DistributionPointName::NameRelativeToCrlIssuer(Rdn::from_content(alt.content()))
        } else {
            return Err(unexpected(&alt));
        });
        next = pull(&mut it)?;
    }
    if let Some(f) = next.filter(|f| is_context(f, 1, false)) {
        out.reasons =
            Some(BitString::decode(f.content(), Mode::Der, true).map_err(|e| inside(e, &f))?);
        next = pull(&mut it)?;
    }
    if let Some(f) = next.filter(|f| is_context(f, 2, true)) {
        out.crl_issuer = Some(GeneralNames::from_content(&f, Place::Name, policy)?);
        next = pull(&mut it)?;
    }
    if let Some(extra) = next {
        return Err(unexpected(&extra));
    }
    Ok(out)
}

/// `CRLDistributionPoints`: structure only. RFC 5280 4.2.1.13.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CrlDistributionPoints<'a> {
    content: &'a [u8],
}

impl<'a> CrlDistributionPoints<'a> {
    /// Decode the value of `cRLDistributionPoints` (or `freshestCRL`, which has the same type).
    ///
    /// # Errors
    /// Not a non-empty `SEQUENCE OF DistributionPoint`.
    pub fn decode(value: &'a [u8], policy: &Policy) -> Result<Self, Error> {
        let seq =
            non_empty_sequence_of(value, policy, |f| distribution_point(f, policy).map(|_| ()))?;
        Ok(Self {
            content: seq.content(),
        })
    }

    /// The distribution points, in the order encoded.
    #[must_use]
    pub fn iter(&self) -> Items<'a, DistributionPoint<'a>> {
        Items {
            rest: self.content,
            parse: |t| distribution_point(t, &Policy::LENIENT).ok(),
        }
    }
}

/// One `AccessDescription`. RFC 5280 4.2.2.1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AccessDescription<'a> {
    /// `accessMethod`.
    pub access_method: ObjectIdentifier<'a>,
    /// `accessLocation`.
    pub access_location: GeneralName<'a>,
}

fn access_description<'a>(
    field: &Tlv<'a>,
    policy: &Policy,
) -> Result<AccessDescription<'a>, Error> {
    if !is_sequence(field) {
        return Err(unexpected(field));
    }
    let mut it = kids(field);
    let access_method = oid_of(&take(&mut it, parent_end(field))?)?;
    let loc = take(&mut it, parent_end(field))?;
    finished(&mut it)?;
    Ok(AccessDescription {
        access_method,
        access_location: general_name(&loc, Place::Name, policy)?,
    })
}

/// `AuthorityInfoAccessSyntax`: structure only. RFC 5280 4.2.2.1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuthorityInfoAccess<'a> {
    content: &'a [u8],
}

impl<'a> AuthorityInfoAccess<'a> {
    /// Decode the value of `authorityInfoAccess` (or `subjectInfoAccess`, which has the same type).
    ///
    /// # Errors
    /// Not a non-empty `SEQUENCE OF AccessDescription`.
    pub fn decode(value: &'a [u8], policy: &Policy) -> Result<Self, Error> {
        let seq =
            non_empty_sequence_of(value, policy, |f| access_description(f, policy).map(|_| ()))?;
        Ok(Self {
            content: seq.content(),
        })
    }

    /// The access descriptions, in the order encoded.
    #[must_use]
    pub fn iter(&self) -> Items<'a, AccessDescription<'a>> {
        Items {
            rest: self.content,
            parse: |t| access_description(t, &Policy::LENIENT).ok(),
        }
    }
}

into_iter!(ExtendedKeyUsage, ObjectIdentifier<'a>);
into_iter!(GeneralSubtrees, GeneralSubtree<'a>);
into_iter!(CertificatePolicies, PolicyInformation<'a>);
into_iter!(CrlDistributionPoints, DistributionPoint<'a>);
into_iter!(AuthorityInfoAccess, AccessDescription<'a>);
