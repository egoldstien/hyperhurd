//! The few DER writes the X9.63 and X9.42 key-derivation modules need: a definite-length tag-length-value, and the shape
//! check of an `OBJECT IDENTIFIER` value. Crate-private; no parser.

use crate::error::Error;
use alloc::vec::Vec;

/// The length of the DER length octets for a content of `n` octets: one octet below 128, else one plus the octets of `n`.
pub(crate) fn len_octets(n: usize) -> usize {
    if n < 128 {
        1
    } else {
        1 + (usize::BITS - n.leading_zeros()).div_ceil(8) as usize
    }
}

/// Appends the DER definite length of `n`.
fn push_len(out: &mut Vec<u8>, n: usize) {
    if n < 128 {
        out.push(u8::try_from(n).unwrap_or(0));
    } else {
        let bytes = n.to_be_bytes();
        let skip = bytes.iter().take_while(|&&b| b == 0).count();
        out.push(0x80 | u8::try_from(bytes.len() - skip).unwrap_or(0));
        out.extend_from_slice(&bytes[skip..]);
    }
}

/// Appends `tag`, the DER length of `content` and `content`.
pub(crate) fn push_tlv(out: &mut Vec<u8>, tag: u8, content: &[u8]) {
    out.push(tag);
    push_len(out, content.len());
    out.extend_from_slice(content);
}

/// Appends an `[n] EXPLICIT OCTET STRING`: the context tag `0xa0 | n`, wrapping `04 len content`.
pub(crate) fn push_explicit_octets(out: &mut Vec<u8>, n: u8, content: &[u8]) {
    out.push(0xa0 | n);
    push_len(out, 1 + len_octets(content.len()) + content.len());
    push_tlv(out, 0x04, content);
}

/// Whether `content` can be the value octets of an `OBJECT IDENTIFIER`: at least one octet, every subidentifier ends in an
/// octet with the high bit clear, and none starts with `0x80` (a padded base-128 number). The first subidentifier is not
/// split into its two arcs.
pub(crate) fn check_oid_content(content: &[u8]) -> Result<(), Error> {
    const BAD: &str = "object identifier value octets";
    if content.last().is_none_or(|b| b & 0x80 != 0) {
        return Err(Error::Invalid(BAD));
    }
    let mut start = true;
    for &b in content {
        if start && b == 0x80 {
            return Err(Error::Invalid(BAD));
        }
        start = b & 0x80 == 0;
    }
    Ok(())
}
