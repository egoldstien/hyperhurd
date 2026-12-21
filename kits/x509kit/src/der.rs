//! Small helpers over berkit's `Tlv`: tag tests, child iteration with errors, offsets.

use berkit::tag::Class;
use berkit::tlv::{Children, Limits, Tlv};
use berkit::{Error as BerError, Mode};

use crate::error::{Error, StructureKind};

/// X.680 18.2.
pub(crate) const BOOLEAN: u64 = 1;
/// X.680 19.8.
pub(crate) const INTEGER: u64 = 2;
/// X.680 22.8.
pub(crate) const BIT_STRING: u64 = 3;
/// X.680 23.2.
pub(crate) const OCTET_STRING: u64 = 4;
/// X.680 32.2.
pub(crate) const OBJECT_IDENTIFIER: u64 = 6;
/// X.680 25.17; sequence-of uses the same number.
pub(crate) const SEQUENCE: u64 = 16;
/// X.680 28.2; set uses the same number.
pub(crate) const SET_OF: u64 = 17;
/// X.680 47.3.
pub(crate) const UTC_TIME: u64 = 23;
/// X.680 46.3.
pub(crate) const GENERALIZED_TIME: u64 = 24;

/// Limits for a re-read of bytes already validated under the caller's limits: never the reason for a failure.
pub(crate) const LOOSE: Limits = Limits {
    max_depth: Limits::HARD_MAX_DEPTH,
    max_content_length: u64::MAX,
};

/// Parse one element in DER mode with the given limits. Trailing octets are left to the caller.
pub(crate) fn parse<'a>(input: &'a [u8], limits: &Limits) -> Result<(Tlv<'a>, &'a [u8]), Error> {
    Ok(Tlv::parse(input, Mode::Der, limits)?)
}

/// Parse exactly one element.
pub(crate) fn parse_exact<'a>(input: &'a [u8], limits: &Limits) -> Result<Tlv<'a>, Error> {
    Ok(Tlv::parse_exact(input, Mode::Der, limits)?)
}

pub(crate) fn is_sequence(field: &Tlv<'_>) -> bool {
    is_universal(field, SEQUENCE, true)
}

pub(crate) fn is_universal(field: &Tlv<'_>, number: u64, constructed: bool) -> bool {
    let tag = field.tag();
    tag.class == Class::Universal && tag.number == number && tag.constructed == constructed
}

pub(crate) fn is_context(field: &Tlv<'_>, number: u64, constructed: bool) -> bool {
    let tag = field.tag();
    tag.class == Class::ContextSpecific && tag.number == number && tag.constructed == constructed
}

pub(crate) fn pull<'a>(kids: &mut Children<'a>) -> Result<Option<Tlv<'a>>, Error> {
    match kids.next() {
        None => Ok(None),
        Some(Ok(child)) => Ok(Some(child)),
        Some(Err(err)) => Err(Error::Der(err)),
    }
}

pub(crate) fn take<'a>(kids: &mut Children<'a>, missing_at: usize) -> Result<Tlv<'a>, Error> {
    pull(kids)?.ok_or(Error::structure(StructureKind::MissingField, missing_at))
}

pub(crate) fn finished(kids: &mut Children<'_>) -> Result<(), Error> {
    if let Some(extra) = pull(kids)? {
        Err(Error::structure(StructureKind::ExtraField, extra.offset()))
    } else {
        Ok(())
    }
}

pub(crate) fn unexpected(field: &Tlv<'_>) -> Error {
    Error::structure(StructureKind::UnexpectedTag, field.offset())
}

pub(crate) fn parent_end(field: &Tlv<'_>) -> usize {
    field.offset() + field.encoding().len()
}

pub(crate) fn content_base(field: &Tlv<'_>) -> usize {
    field.offset() + field.header().len()
}

/// A berkit error inside `field`'s contents, re-based onto the offsets of the enclosing slice.
pub(crate) fn inside(err: BerError, field: &Tlv<'_>) -> Error {
    Error::at(err, content_base(field))
}

/// `INTEGER (0..MAX)` as a `u64`.
pub(crate) fn unsigned(field: &Tlv<'_>) -> Result<u64, Error> {
    if !is_universal(field, INTEGER, false) {
        return Err(unexpected(field));
    }
    let value =
        berkit::integer::decode(field.content(), Mode::Der).map_err(|e| inside(e, field))?;
    value.to_u64().ok_or(Error::structure(
        StructureKind::IntegerRange,
        field.offset(),
    ))
}

/// Children of `field` (constructed), each as a parsed element or the first error.
pub(crate) fn kids<'a>(field: &Tlv<'a>) -> Children<'a> {
    field.children()
}
