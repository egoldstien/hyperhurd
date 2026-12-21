//! `GeneralName` and `GeneralNames`. RFC 5280 A.2 (`GeneralName`, `AnotherName`, `EDIPartyName`).
//!
//! The module is IMPLICIT TAGS (RFC 5280 A.2), so a tagged `IA5String`, `OCTET STRING`, `OBJECT IDENTIFIER`,
//! `AnotherName`, `ORAddress` or `EDIPartyName` replaces its own identifier octets; `directoryName` is a `Name`,
//! which is a `CHOICE`, and a tag on a `CHOICE` is explicit (X.680 31.2.7), so `[4]` wraps the `SEQUENCE`.

use berkit::Mode;
use berkit::oid::ObjectIdentifier;
use berkit::tlv::Tlv;

use crate::der::{
    LOOSE, OBJECT_IDENTIFIER, finished, inside, is_context, is_sequence, is_universal, kids, take,
    unexpected,
};
use crate::error::{Error, StructureKind};
use crate::name::{Name, name};
use crate::policy::Policy;

/// One `GeneralName`. A string alternative is checked against the `IA5String` alphabet when `GeneralNames` is
/// decoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum GeneralName<'a> {
    /// `otherName [0]`: `type-id` and the complete encoding of the `[0] EXPLICIT` value inside it.
    OtherName {
        /// `type-id`.
        type_id: ObjectIdentifier<'a>,
        /// The encoding of the one element inside the explicit `[0]` wrapper.
        value: &'a [u8],
    },
    /// `rfc822Name [1]`.
    Rfc822Name(&'a str),
    /// `dNSName [2]`.
    DnsName(&'a str),
    /// `x400Address [3]`: the complete encoding of the tagged element. Its inside (`ORAddress`) is not read.
    X400Address(&'a [u8]),
    /// `directoryName [4]`.
    DirectoryName(Name<'a>),
    /// `ediPartyName [5]`: the complete encoding of the tagged element. Its inside is not read.
    EdiPartyName(&'a [u8]),
    /// `uniformResourceIdentifier [6]`.
    Uri(&'a str),
    /// `iPAddress [7]`: 4 or 16 octets in a name, 8 or 32 (address and mask) in a name constraint.
    IpAddress(&'a [u8]),
    /// `registeredID [8]`.
    RegisteredId(ObjectIdentifier<'a>),
}

/// Where a `GeneralName` sits, which decides the lengths an `iPAddress` may have.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Place {
    /// A name of a certificate: RFC 5280 4.2.1.6, four or sixteen octets.
    Name,
    /// The base of a `GeneralSubtree`: RFC 5280 4.2.1.10, eight or thirty-two octets.
    Constraint,
}

impl<'a> GeneralName<'a> {
    /// Decode one `GeneralName` from its complete encoding (where an `iPAddress` is an address, 4 or 16 octets).
    ///
    /// # Errors
    /// The encoding is not one `GeneralName`.
    pub fn decode(encoding: &'a [u8], policy: &Policy) -> Result<Self, Error> {
        let (tlv, rest) = crate::der::parse(encoding, &policy.limits)?;
        if !rest.is_empty() {
            return Err(Error::structure(
                StructureKind::ExtraField,
                tlv.encoding().len(),
            ));
        }
        general_name(&tlv, Place::Name, policy)
    }
}

pub(crate) fn general_name<'a>(
    field: &Tlv<'a>,
    place: Place,
    policy: &Policy,
) -> Result<GeneralName<'a>, Error> {
    let tag = field.tag();
    if tag.class != berkit::tag::Class::ContextSpecific {
        return Err(unexpected(field));
    }
    let ia5 = |f: &Tlv<'a>| -> Result<&'a str, Error> {
        if f.is_constructed() {
            return Err(unexpected(f));
        }
        berkit::strings::validate_ia5(f.content()).map_err(|e| inside(e, f))?;
        core::str::from_utf8(f.content()).map_err(|_| unexpected(f))
    };
    match (tag.number, tag.constructed) {
        (0, true) => {
            let mut it = kids(field);
            let end = field.offset() + field.encoding().len();
            let id = take(&mut it, end)?;
            if !is_universal(&id, OBJECT_IDENTIFIER, false) {
                return Err(unexpected(&id));
            }
            let type_id =
                ObjectIdentifier::decode(id.content(), Mode::Der).map_err(|e| inside(e, &id))?;
            let wrap = take(&mut it, end)?;
            finished(&mut it)?;
            if !is_context(&wrap, 0, true) {
                return Err(unexpected(&wrap));
            }
            let mut inner = kids(&wrap);
            let value = take(&mut inner, wrap.offset() + wrap.encoding().len())?;
            finished(&mut inner)?;
            Ok(GeneralName::OtherName {
                type_id,
                value: value.encoding(),
            })
        }
        (1, false) => Ok(GeneralName::Rfc822Name(ia5(field)?)),
        (2, false) => Ok(GeneralName::DnsName(ia5(field)?)),
        (3, true) => Ok(GeneralName::X400Address(field.encoding())),
        (4, true) => {
            let mut it = kids(field);
            let end = field.offset() + field.encoding().len();
            let inner = take(&mut it, end)?;
            finished(&mut it)?;
            if !is_sequence(&inner) {
                return Err(unexpected(&inner));
            }
            Ok(GeneralName::DirectoryName(name(&inner, false, policy)?))
        }
        (5, true) => Ok(GeneralName::EdiPartyName(field.encoding())),
        (6, false) => Ok(GeneralName::Uri(ia5(field)?)),
        (7, false) => {
            let ok = match place {
                Place::Name => matches!(field.content().len(), 4 | 16),
                Place::Constraint => matches!(field.content().len(), 8 | 32),
            };
            if ok {
                Ok(GeneralName::IpAddress(field.content()))
            } else {
                Err(Error::structure(
                    StructureKind::IpAddressLength,
                    field.offset(),
                ))
            }
        }
        (8, false) => Ok(GeneralName::RegisteredId(
            ObjectIdentifier::decode(field.content(), Mode::Der).map_err(|e| inside(e, field))?,
        )),
        (0..=8, _) => Err(unexpected(field)),
        _ => Err(Error::structure(
            StructureKind::UnknownGeneralName,
            field.offset(),
        )),
    }
}

/// `GeneralNames`: a non-empty sequence of [`GeneralName`], every one already checked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GeneralNames<'a> {
    content: &'a [u8],
}

impl<'a> GeneralNames<'a> {
    /// Decode the `SEQUENCE SIZE (1..MAX) OF GeneralName` from its complete encoding (the value of a
    /// `subjectAltName` or `issuerAltName` extension).
    ///
    /// # Errors
    /// Not a sequence, empty, or one name is malformed.
    pub fn decode(encoding: &'a [u8], policy: &Policy) -> Result<Self, Error> {
        let tlv = crate::der::parse_exact(encoding, &policy.limits)?;
        if !is_sequence(&tlv) {
            return Err(unexpected(&tlv));
        }
        Self::from_content(&tlv, Place::Name, policy)
    }

    /// The names of `tlv`'s children, whatever tag the wrapper has (a `SEQUENCE`, or an implicit context tag).
    pub(crate) fn from_content(
        tlv: &Tlv<'a>,
        place: Place,
        policy: &Policy,
    ) -> Result<Self, Error> {
        let mut count = 0usize;
        for child in kids(tlv) {
            general_name(&child?, place, policy)?;
            count += 1;
        }
        if count == 0 {
            return Err(Error::structure(StructureKind::EmptySequence, tlv.offset()));
        }
        Ok(Self {
            content: tlv.content(),
        })
    }

    /// The names, in the order encoded.
    #[must_use]
    pub const fn iter(&self) -> GeneralNameIter<'a> {
        GeneralNameIter {
            rest: self.content,
            place: Place::Name,
        }
    }
}

impl<'a> IntoIterator for &GeneralNames<'a> {
    type Item = GeneralName<'a>;
    type IntoIter = GeneralNameIter<'a>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

/// Iterator of [`GeneralName`].
#[derive(Clone, Debug)]
pub struct GeneralNameIter<'a> {
    rest: &'a [u8],
    place: Place,
}

impl<'a> Iterator for GeneralNameIter<'a> {
    type Item = GeneralName<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.rest.is_empty() {
            return None;
        }
        let (tlv, rest) = Tlv::parse(self.rest, Mode::Der, &LOOSE).ok()?;
        self.rest = rest;
        // Validated under the caller's policy when built; the loosest policy cannot refuse what it accepted.
        general_name(&tlv, self.place, &Policy::LENIENT).ok()
    }
}
