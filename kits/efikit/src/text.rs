//! Null-terminated little-endian UTF-16 (`CHAR16`) strings, validated once at parse so decoding cannot fail.
//!
//! UEFI 2.11 2.3.1 says `CHAR16` strings are UCS-2 unless stated otherwise. This crate also accepts a valid
//! surrogate pair and refuses an unpaired one (`docs/sources.md`).

use crate::Error;

/// A validated `CHAR16` string, without its terminator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Utf16Str<'a> {
    bytes: &'a [u8],
}

impl<'a> Utf16Str<'a> {
    /// Read a string that ends at the first `0x0000` unit; return it and the bytes after the terminator.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] when no terminator is found, [`Error::Invalid`] for an unpaired surrogate.
    pub fn parse_nul_terminated(buf: &'a [u8]) -> Result<(Self, &'a [u8]), Error> {
        let mut at = 0;
        while let Some(unit) = buf.get(at..at + 2) {
            if unit == [0, 0] {
                let bytes = &buf[..at];
                check(bytes)?;
                return Ok((Self { bytes }, &buf[at + 2..]));
            }
            at += 2;
        }
        Err(Error::Truncated)
    }

    /// The raw bytes, terminator excluded.
    #[must_use]
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// Whether the string has no characters.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// The characters.
    pub fn chars(&self) -> impl Iterator<Item = char> + 'a {
        char::decode_utf16(units(self.bytes)).map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
    }

    /// Whether the string equals `text`.
    #[must_use]
    pub fn equals(&self, text: &str) -> bool {
        self.chars().eq(text.chars())
    }
}

fn units(bytes: &[u8]) -> impl Iterator<Item = u16> + '_ {
    bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
}

fn check(bytes: &[u8]) -> Result<(), Error> {
    if char::decode_utf16(units(bytes)).any(|c| c.is_err()) {
        return Err(Error::Invalid("unpaired surrogate in a CHAR16 string"));
    }
    Ok(())
}
