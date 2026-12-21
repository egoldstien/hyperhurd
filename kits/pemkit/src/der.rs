//! Thin helpers over berkit's reader and writer. This crate has no ASN.1 parser of its own: framing, lengths,
//! minimal INTEGERs, BIT STRING and OID content rules all come from berkit, in the mode the caller chose.
//!
//! The berkit types that appear in this crate's public signatures are re-exported here ([`Error`], [`ErrorClass`],
//! [`Mode`]) so a consumer matches on a [`crate::KeyError`] without a direct berkit dependency. They are berkit's
//! own types, not wrappers:
//!
//! ```
//! use pemkit::{KeyError, key, der::ErrorClass};
//! let err = key::parse_pkcs8(&[0x30, 0x05, 0x02], pemkit::Encoding::Der).unwrap_err();
//! let KeyError::Der(e) = err else { panic!() };
//! assert_eq!(e.class, ErrorClass::Truncated);
//! ```

use crate::error::KeyError;
use crate::zeroize::{Secret, zeroize_vec};
use alloc::vec::Vec;
use berkit::bitstring::BitString;
use berkit::integer;
use berkit::oid::ObjectIdentifier;
use berkit::tag::{Class, Tag};
use berkit::tlv::{self, Limits, Tlv};

/// berkit's error, the payload of [`crate::KeyError::Der`] and its `class` and `offset` fields: the same type as
/// `berkit::Error`, from berkit 377f1be. Also named [`crate::DerError`].
pub use berkit::Error;
/// The class of a berkit [`Error`] (its `class` field): the same type as `berkit::ErrorClass`, from berkit 377f1be.
pub use berkit::ErrorClass;
/// The BER or DER choice berkit takes (`Mode::Der`, `Mode::Ber`): the same type as `berkit::Mode`, from berkit
/// 377f1be (the sibling checkout this crate was built and tested against).
pub use berkit::Mode;

/// Nesting and length bounds for everything read here: a PKCS #8 key nests four levels, so 32 is generous, and no
/// key is larger than a few kilobytes, so 16 MiB is a hard stop (policy).
pub(crate) const LIMITS: Limits = Limits {
    max_depth: 32,
    max_content_length: 1 << 24,
};

/// Deepest nesting of a constructed OCTET STRING that is flattened (BER only; policy).
const MAX_STRING_NESTING: usize = 8;

pub(crate) const SEQUENCE: Tag = Tag::new(Class::Universal, true, 16);
pub(crate) const INTEGER: Tag = Tag::new(Class::Universal, false, 2);
pub(crate) const BIT_STRING: Tag = Tag::new(Class::Universal, false, 3);
pub(crate) const OCTET_STRING: Tag = Tag::new(Class::Universal, false, 4);
pub(crate) const NULL: Tag = Tag::new(Class::Universal, false, 5);
pub(crate) const OID: Tag = Tag::new(Class::Universal, false, 6);

/// `[n]` constructed (an EXPLICIT tag or an IMPLICIT one on a constructed type).
pub(crate) const fn ctx_constructed(n: u64) -> Tag {
    Tag::new(Class::ContextSpecific, true, n)
}

/// `[n]` primitive (an IMPLICIT tag on a primitive type).
pub(crate) const fn ctx_primitive(n: u64) -> Tag {
    Tag::new(Class::ContextSpecific, false, n)
}

/// Parse exactly one top-level element: trailing octets are an error.
pub(crate) fn parse_exact(data: &[u8], mode: Mode) -> Result<Tlv<'_>, KeyError> {
    Ok(Tlv::parse_exact(data, mode, &LIMITS)?)
}

/// The children of a constructed element, which must carry `tag`.
pub(crate) fn children<'a>(
    t: &Tlv<'a>,
    tag: Tag,
    what: &'static str,
) -> Result<Vec<Tlv<'a>>, KeyError> {
    if t.tag() != tag {
        return Err(KeyError::Invalid(what));
    }
    t.children().map(|c| c.map_err(KeyError::Der)).collect()
}

/// A `SEQUENCE`'s children.
pub(crate) fn sequence<'a>(t: &Tlv<'a>, what: &'static str) -> Result<Vec<Tlv<'a>>, KeyError> {
    children(t, SEQUENCE, what)
}

/// The contents of a primitive element that must carry `tag`.
pub(crate) fn primitive<'a>(
    t: &Tlv<'a>,
    tag: Tag,
    what: &'static str,
) -> Result<&'a [u8], KeyError> {
    if t.tag() == tag {
        Ok(t.content())
    } else {
        Err(KeyError::Invalid(what))
    }
}

/// A non-negative INTEGER as its big-endian magnitude without a pad octet (zero is `[0]`).
pub(crate) fn unsigned<'a>(t: &Tlv<'a>, what: &'static str) -> Result<&'a [u8], KeyError> {
    let content = primitive(t, INTEGER, what)?;
    integer::decode(content, Mode::Der)?
        .unsigned_bytes()
        .ok_or(KeyError::Invalid(what))
}

/// An INTEGER small enough for `u64` and not negative.
pub(crate) fn small_unsigned(t: &Tlv<'_>, what: &'static str) -> Result<u64, KeyError> {
    let content = primitive(t, INTEGER, what)?;
    integer::decode(content, Mode::Der)?
        .to_u64()
        .ok_or(KeyError::Invalid(what))
}

/// An OBJECT IDENTIFIER element, as its validated contents octets.
pub(crate) fn oid<'a>(t: &Tlv<'a>, what: &'static str) -> Result<&'a [u8], KeyError> {
    let content = primitive(t, OID, what)?;
    Ok(ObjectIdentifier::decode(content, Mode::Der)?.contents())
}

/// The data octets of BIT STRING contents whose unused-bit count is zero (a key, never a flag set).
pub(crate) fn bit_string_octets<'a>(
    content: &'a [u8],
    what: &'static str,
) -> Result<&'a [u8], KeyError> {
    let bits = BitString::decode(content, Mode::Der, false)?;
    if bits.unused_bits() != 0 || bits.is_empty() {
        return Err(KeyError::Invalid(what));
    }
    Ok(bits.data())
}

/// A BIT STRING element (universal 3, primitive) as [`bit_string_octets`]; a constructed one is unsupported.
pub(crate) fn whole_octets_bit_string<'a>(
    t: &Tlv<'a>,
    what: &'static str,
) -> Result<&'a [u8], KeyError> {
    if t.tag().class == Class::Universal && t.tag().number == 3 && t.tag().constructed {
        return Err(KeyError::Unsupported("constructed BIT STRING"));
    }
    bit_string_octets(primitive(t, BIT_STRING, what)?, what)
}

pub(crate) fn is_universal_octet_string(t: &Tlv<'_>) -> bool {
    let tag = t.tag();
    tag.class == Class::Universal && tag.number == 4
}

/// The value of an OCTET STRING element, copied into a wiping buffer. Primitive in either mode; a constructed
/// one (X.690 §8.7.3) only in BER, flattened to at most [`MAX_STRING_NESTING`] levels.
pub(crate) fn octet_string(
    t: &Tlv<'_>,
    mode: Mode,
    what: &'static str,
) -> Result<Secret, KeyError> {
    if !is_universal_octet_string(t) {
        return Err(KeyError::Invalid(what));
    }
    let mut out = Vec::new();
    match flatten(t, mode, 0, &mut out) {
        Ok(()) => Ok(Secret::new(out)),
        Err(e) => {
            zeroize_vec(&mut out);
            Err(e)
        }
    }
}

fn flatten(t: &Tlv<'_>, mode: Mode, depth: usize, out: &mut Vec<u8>) -> Result<(), KeyError> {
    if !t.is_constructed() {
        out.extend_from_slice(t.content());
        return Ok(());
    }
    if mode.is_der() {
        return Err(KeyError::Invalid("constructed OCTET STRING in DER"));
    }
    if depth >= MAX_STRING_NESTING {
        return Err(KeyError::Unsupported("OCTET STRING nested too deeply"));
    }
    for c in t.children() {
        let c = c?;
        if !is_universal_octet_string(&c) {
            return Err(KeyError::Invalid("segment of a constructed OCTET STRING"));
        }
        flatten(&c, mode, depth + 1, out)?;
    }
    Ok(())
}

// ---- writing -------------------------------------------------------------------------------------------------

/// A growing encoding that wipes itself when dropped.
#[derive(Default)]
pub(crate) struct Buf(pub Vec<u8>);

impl Drop for Buf {
    fn drop(&mut self) {
        zeroize_vec(&mut self.0);
    }
}

/// `tag` (definite, minimal length) around `content`.
pub(crate) fn wrap(tag: &Tag, content: &[u8]) -> Buf {
    let mut out = alloc::vec![0u8; tlv::encoded_len(tag, content.len())];
    // The buffer was sized by `encoded_len`, and the tags used here are never UNIVERSAL 0, so this cannot fail.
    let n = tlv::write_tlv(tag, content, &mut out).unwrap_or(0);
    out.truncate(n);
    Buf(out)
}

/// An INTEGER holding the non-negative number with big-endian magnitude `magnitude` (leading zeros ignored).
pub(crate) fn unsigned_integer(magnitude: &[u8]) -> Buf {
    let mut tmp = alloc::vec![0u8; magnitude.len() + 1];
    let n = integer::encode_magnitude(false, magnitude, &mut tmp).unwrap_or(0);
    let out = wrap(&INTEGER, &tmp[..n]);
    zeroize_vec(&mut tmp);
    out
}
