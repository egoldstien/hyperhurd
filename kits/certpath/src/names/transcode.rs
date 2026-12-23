//! RFC 4518 2.1, the transcode step, for the string types that are not already `str`.
//!
//! - `BMPString` is a sequence of 16-bit code units, big-endian, two octets per character (X.690 8.23.8: one
//!   character is one cell of the Basic Multilingual Plane, so there is no surrogate pair). A surrogate code unit
//!   (U+D800 to U+DFFF) is not a character of the type and is refused, not paired: UTF-16 would pair it, UCS-2 has no
//!   such pairs. An odd number of octets is refused.
//! - `UniversalString` is UCS-4 big-endian, four octets per character. A value above U+10FFFF or in the surrogate
//!   range is not a Unicode scalar value and is refused.
//! - `TeletexString` has no standard mapping (RFC 4518 2.1 paragraph 4: "a local matter"). The only mapping built is
//!   the ISO 8859-1 reading of the legacy implementations (RFC 5280 section 8, the paragraph on `TeletexString`), and only
//!   when the caller asks for it ([`crate::names::TeletexMapping::Latin1`]).
//!
//! The outputs are the transcoded strings; steps 2 to 6 are [`super::prep::prepare`].

use alloc::string::String;

/// Why a value could not be transcoded. A fixed value that carries no input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum TranscodeError {
    /// The octet count is not a whole number of characters (odd for `BMPString`, not a multiple of 4 for
    /// `UniversalString`).
    Length,
    /// A code unit or code point is a surrogate (U+D800 to U+DFFF), or above U+10FFFF, so not a character.
    NotACharacter,
}

/// A `BMPString` (UCS-2, big-endian) as text.
///
/// # Errors
/// [`TranscodeError::Length`] for an odd octet count; [`TranscodeError::NotACharacter`] for a surrogate code unit.
pub fn bmp_to_string(octets: &[u8]) -> Result<String, TranscodeError> {
    if octets.len() % 2 != 0 {
        return Err(TranscodeError::Length);
    }
    octets
        .chunks_exact(2)
        .map(|c| char::from_u32(u32::from(u16::from_be_bytes([c[0], c[1]]))))
        .collect::<Option<String>>()
        .ok_or(TranscodeError::NotACharacter)
}

/// A `UniversalString` (UCS-4, big-endian) as text.
///
/// # Errors
/// [`TranscodeError::Length`] when the octet count is not a multiple of 4; [`TranscodeError::NotACharacter`] for a
/// surrogate or a value above U+10FFFF.
pub fn universal_to_string(octets: &[u8]) -> Result<String, TranscodeError> {
    if octets.len() % 4 != 0 {
        return Err(TranscodeError::Length);
    }
    octets
        .chunks_exact(4)
        .map(|c| char::from_u32(u32::from_be_bytes([c[0], c[1], c[2], c[3]])))
        .collect::<Option<String>>()
        .ok_or(TranscodeError::NotACharacter)
}

/// A `TeletexString` read as ISO 8859-1: every octet is the code point of the same number.
///
/// This is the reading OpenSSL and the Python pkix reader apply (`docs/notes/oracles.md`), exact for the
/// certificates that put Latin-1 text in a `TeletexString` and wrong for real T.61 text that uses the escape
/// sequences or the non-spacing diacritical marks of ITU-T T.61 (RFC 5280 section 8: such comparisons give false
/// positives and negatives). The C0 and C1 control octets map to the control code points, which step 2 of the
/// preparation then maps to nothing.
#[must_use]
pub fn teletex_latin1_to_string(octets: &[u8]) -> String {
    octets.iter().map(|&b| char::from(b)).collect()
}
