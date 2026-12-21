//! `Name`: typed relative distinguished names. RFC 5280 4.1.2.4 and A.1 (`Name`, `RDNSequence`,
//! `RelativeDistinguishedName`, `AttributeTypeAndValue`).
//!
//! A [`Name`] is only built after every relative distinguished name and attribute in it has been walked, so its
//! iterators cannot meet a damaged element: they end exactly where the name ends. Comparing names is not done
//! here (RFC 5280 7.1 is the comparison rules, a validator's job).

use berkit::oid::ObjectIdentifier;
use berkit::tlv::Tlv;
use berkit::{Error as BerError, ErrorClass, Mode};

use crate::der::{
    OBJECT_IDENTIFIER, SET_OF, content_base, finished, inside, is_sequence, is_universal, kids,
    parse, take, unexpected,
};
use crate::error::{Error, StructureKind};
use crate::policy::Policy;

/// A `Name`, which is an `RDNSequence`. A `CHOICE` of one alternative adds no octets (X.690 8.13).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Name<'a> {
    content: &'a [u8],
}

impl<'a> Name<'a> {
    /// True when the name is an empty sequence. A subject may be empty (RFC 5280 4.1.2.6); an issuer read by
    /// [`read`](crate::read) is not.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.content.is_empty()
    }

    /// Relative distinguished names in the order they were encoded.
    #[must_use]
    pub const fn rdns(&self) -> Rdns<'a> {
        Rdns { rest: self.content }
    }

    /// The contents of the sequence: the encodings of the relative distinguished names, back to back.
    #[must_use]
    pub const fn content(&self) -> &'a [u8] {
        self.content
    }

    /// Decode a `Name` from its complete encoding (the `SEQUENCE` with its header), as found inside an extension.
    ///
    /// # Errors
    /// The name is not a well-formed `RDNSequence`.
    pub fn decode(encoding: &'a [u8], policy: &Policy) -> Result<Self, Error> {
        let (tlv, rest) = parse(encoding, &policy.limits)?;
        if !rest.is_empty() {
            return Err(Error::structure(
                StructureKind::ExtraField,
                tlv.encoding().len(),
            ));
        }
        name(&tlv, false, policy)
    }
}

/// Iterator of [`Rdn`] over a [`Name`].
#[derive(Clone, Debug)]
pub struct Rdns<'a> {
    rest: &'a [u8],
}

impl<'a> Iterator for Rdns<'a> {
    type Item = Rdn<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        let (tlv, rest) = next_tlv(self.rest)?;
        self.rest = rest;
        Some(Rdn {
            content: tlv.content(),
        })
    }
}

/// One `RelativeDistinguishedName`: a set of one or more attributes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rdn<'a> {
    content: &'a [u8],
}

impl<'a> Rdn<'a> {
    /// An `Rdn` over the contents of a set already validated by [`rdn_body`].
    pub(crate) const fn from_content(content: &'a [u8]) -> Self {
        Self { content }
    }

    /// Attributes of this relative distinguished name, in the order encoded.
    #[must_use]
    pub const fn attributes(&self) -> Attributes<'a> {
        Attributes { rest: self.content }
    }
}

/// Iterator of [`Attribute`] over one [`Rdn`].
#[derive(Clone, Debug)]
pub struct Attributes<'a> {
    rest: &'a [u8],
}

impl<'a> Iterator for Attributes<'a> {
    type Item = Attribute<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        let (tlv, rest) = next_tlv(self.rest)?;
        self.rest = rest;
        // The name was validated when it was built, so an attribute here is always well formed.
        attribute(&tlv).ok()
    }
}

/// `AttributeTypeAndValue`: an object identifier and the encoding of `AttributeValue`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Attribute<'a> {
    /// `type`.
    pub oid: ObjectIdentifier<'a>,
    /// Encoding of `value`, including its identifier and length octets.
    pub value: &'a [u8],
}

/// An attribute value read as a string, by the alternative it was encoded as.
///
/// The text alternatives hold the contents after the alphabet of the type was checked
/// ([`Attribute::typed_value`]); a type that is not a string is [`AttributeValue::Other`] with its whole encoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttributeValue<'a> {
    /// `UTF8String` (universal 12), valid UTF-8.
    Utf8(&'a str),
    /// `PrintableString` (universal 19), within the printable alphabet.
    Printable(&'a str),
    /// `IA5String` (universal 22), 7-bit.
    Ia5(&'a str),
    /// `NumericString` (universal 18).
    Numeric(&'a str),
    /// `TeletexString` (universal 20), contents as encoded: no table is applied.
    Teletex(&'a [u8]),
    /// `BMPString` (universal 30): UTF-16BE octets, two per character.
    Bmp(&'a [u8]),
    /// `UniversalString` (universal 28): UCS-4BE octets, four per character.
    Universal(&'a [u8]),
    /// Any other type; the whole encoding of the value.
    Other(&'a [u8]),
}

impl<'a> Attribute<'a> {
    /// The value as a string alternative, with the alphabet of its type checked.
    ///
    /// # Errors
    /// The value is not one element, or it is a string type whose contents break its alphabet (berkit's error
    /// class, offsets counted from the start of the value encoding). A reader keeps such a value as bytes in
    /// [`Attribute::value`]; this accessor is the strict view.
    pub fn typed_value(&self) -> Result<AttributeValue<'a>, Error> {
        let (tlv, rest) = Tlv::parse(self.value, Mode::Der, &crate::der::LOOSE)?;
        if !rest.is_empty() {
            return Err(Error::structure(
                StructureKind::ExtraField,
                tlv.encoding().len(),
            ));
        }
        let c = tlv.content();
        let tag = tlv.tag();
        if tag.class != berkit::tag::Class::Universal || tag.constructed {
            return Ok(AttributeValue::Other(self.value));
        }
        let text = |c: &'a [u8], check: fn(&[u8]) -> Result<(), BerError>| {
            check(c).map_err(|e| inside(e, &tlv))?;
            // The alphabets checked are 7-bit or UTF-8 validated, so this cannot fail; a failure is reported
            // as the UTF-8 class berkit would use.
            core::str::from_utf8(c)
                .map_err(|_| Error::Der(BerError::new(ErrorClass::BadContents, content_base(&tlv))))
        };
        Ok(match tag.number {
            12 => AttributeValue::Utf8(text(c, berkit::strings::validate_utf8)?),
            19 => AttributeValue::Printable(text(c, berkit::strings::validate_printable)?),
            22 => AttributeValue::Ia5(text(c, berkit::strings::validate_ia5)?),
            18 => AttributeValue::Numeric(text(c, berkit::strings::validate_numeric)?),
            20 => AttributeValue::Teletex(c),
            30 => {
                berkit::strings::validate_bmp(c).map_err(|e| inside(e, &tlv))?;
                AttributeValue::Bmp(c)
            }
            28 => {
                berkit::strings::validate_universal(c).map_err(|e| inside(e, &tlv))?;
                AttributeValue::Universal(c)
            }
            _ => AttributeValue::Other(self.value),
        })
    }
}

pub(crate) fn name<'a>(field: &Tlv<'a>, issuer: bool, policy: &Policy) -> Result<Name<'a>, Error> {
    if !is_sequence(field) {
        return Err(unexpected(field));
    }
    let mut count = 0usize;
    for rdn in field.children() {
        let rdn = rdn?;
        one_rdn(&rdn, policy)?;
        count += 1;
    }
    if issuer && count == 0 {
        return Err(Error::structure(StructureKind::EmptyIssuer, field.offset()));
    }
    Ok(Name {
        content: field.content(),
    })
}

/// A relative distinguished name is a constructed set-of of one or more attributes. X.690 8.12.1, 11.6.
fn one_rdn(rdn: &Tlv<'_>, policy: &Policy) -> Result<(), Error> {
    if !is_universal(rdn, SET_OF, true) {
        return Err(unexpected(rdn));
    }
    rdn_body(rdn, policy)
}

/// The attributes of a relative distinguished name whose identifier octets were already checked (the
/// `nameRelativeToCRLIssuer` alternative carries a context tag instead of the universal `SET`).
pub(crate) fn rdn_body(rdn: &Tlv<'_>, policy: &Policy) -> Result<(), Error> {
    let mut count = 0usize;
    let mut previous: Option<&[u8]> = None;
    for attr in kids(rdn) {
        let attr = attr?;
        attribute(&attr)?;
        if let Some(before) = previous {
            if !policy.accept_unordered_set_of && setof_greater(before, attr.encoding()) {
                return Err(Error::structure(StructureKind::SetOfOrder, attr.offset()));
            }
        }
        previous = Some(attr.encoding());
        count += 1;
    }
    if count == 0 {
        return Err(Error::structure(
            StructureKind::EmptyRelativeDistinguishedName,
            rdn.offset(),
        ));
    }
    Ok(())
}

fn attribute<'a>(field: &Tlv<'a>) -> Result<Attribute<'a>, Error> {
    if !is_sequence(field) {
        return Err(unexpected(field));
    }
    let mut it = field.children();
    let oid = take(&mut it, field.offset() + field.encoding().len())?;
    if !is_universal(&oid, OBJECT_IDENTIFIER, false) {
        return Err(unexpected(&oid));
    }
    let decoded =
        ObjectIdentifier::decode(oid.content(), Mode::Der).map_err(|e| inside(e, &oid))?;
    let value = take(&mut it, field.offset() + field.encoding().len())?;
    finished(&mut it)?;
    Ok(Attribute {
        oid: decoded,
        value: value.encoding(),
    })
}

/// X.690 11.6: pad the shorter encoding with trailing zero octets. True when `first` is greater.
pub(crate) fn setof_greater(first: &[u8], second: &[u8]) -> bool {
    let len = first.len().max(second.len());
    for i in 0..len {
        let left = first.get(i).copied().unwrap_or(0);
        let right = second.get(i).copied().unwrap_or(0);
        if left != right {
            return left > right;
        }
    }
    false
}

fn next_tlv(rest: &[u8]) -> Option<(Tlv<'_>, &[u8])> {
    if rest.is_empty() {
        None
    } else {
        Tlv::parse(rest, Mode::Der, &crate::der::LOOSE).ok()
    }
}
