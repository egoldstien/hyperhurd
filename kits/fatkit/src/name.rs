//! The short (8.3) name of a directory entry (`docs/sources.md` S21, S22, S28, S29).
//!
//! Names are bytes in the OEM code page of the volume's writer (S28). No code page is decoded here: the bytes are
//! returned as they are, with an ASCII-only text view for convenience.

use alloc::string::String;
use alloc::vec::Vec;

use crate::dirent::{E5_ESCAPE, FREE_MARK, is_dot_name, is_dotdot_name};

/// The longest short name in bytes: 8 + the dot + 3.
pub const MAX_SHORT_NAME_LEN: usize = 12;

/// Whether `byte` at position `index` of the 11-byte field is legal in a short name (S21): not below 0x20 (except
/// 0x05 at index 0, the escape for 0xE5), not one of `" * + , . / : ; < = > ? [ \ ] |`, and not an ASCII lower-case
/// letter (which bytes above 0x7F are lower case depends on the code page, so none is judged).
#[must_use]
pub const fn is_legal_name_byte(byte: u8, index: usize) -> bool {
    if byte < 0x20 {
        return byte == E5_ESCAPE && index == 0;
    }
    if byte.is_ascii_lowercase() {
        return false;
    }
    !matches!(
        byte,
        0x22 | 0x2A
            | 0x2B
            | 0x2C
            | 0x2E
            | 0x2F
            | 0x3A
            | 0x3B
            | 0x3C
            | 0x3D
            | 0x3E
            | 0x3F
            | 0x5B
            | 0x5C
            | 0x5D
            | 0x7C
    )
}

/// A short name joined as `BASE.EXT`: trailing spaces trimmed from each part, a dot only when the extension is
/// non-empty. Holds at most [`MAX_SHORT_NAME_LEN`] bytes inline.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShortName {
    bytes: [u8; MAX_SHORT_NAME_LEN],
    len: u8,
    illegal: bool,
}

impl ShortName {
    /// Build from the 11 bytes of `DIR_Name` as stored on disk.
    ///
    /// A leading 0x05 stands for 0xE5 (S21). Bytes the specification lists as illegal (S21), or a first byte of
    /// 0x20, set [`Self::has_illegal_bytes`] but are still returned. The `.` and `..` entries (S22) are not
    /// reported as illegal.
    #[must_use]
    pub fn from_raw(raw: &[u8; 11]) -> Self {
        let dots = is_dot_name(raw) || is_dotdot_name(raw);
        let illegal = !dots
            && (raw[0] == b' '
                || raw
                    .iter()
                    .enumerate()
                    .any(|(i, &b)| !is_legal_name_byte(b, i)));
        let mut field = *raw;
        if field[0] == E5_ESCAPE {
            field[0] = FREE_MARK;
        }
        let base = trim_end_spaces(&field[..8]);
        let ext = trim_end_spaces(&field[8..]);
        let mut bytes = [0u8; MAX_SHORT_NAME_LEN];
        bytes[..base.len()].copy_from_slice(base);
        let mut len = base.len();
        if !ext.is_empty() {
            bytes[len] = b'.';
            len += 1;
            bytes[len..len + ext.len()].copy_from_slice(ext);
            len += ext.len();
        }
        Self {
            bytes,
            len: u8::try_from(len).unwrap_or(0),
            illegal,
        }
    }

    /// The joined name as raw OEM bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }

    /// The joined name as an owned byte vector (at most 12 bytes).
    #[must_use]
    pub fn to_vec(&self) -> Vec<u8> {
        self.as_bytes().to_vec()
    }

    /// Whether the name has a byte S21 lists as illegal, or starts with a space.
    #[must_use]
    pub const fn has_illegal_bytes(&self) -> bool {
        self.illegal
    }

    /// The name as text, ASCII only: a byte of 0x80 or above becomes `_` (S29 returns `_` for a character that
    /// cannot be mapped). This is not a decoding of the OEM code page.
    #[must_use]
    pub fn to_ascii_lossy(&self) -> String {
        self.as_bytes()
            .iter()
            .map(|&b| if b.is_ascii() { char::from(b) } else { '_' })
            .collect()
    }
}

fn trim_end_spaces(part: &[u8]) -> &[u8] {
    let end = part.iter().rposition(|&b| b != b' ').map_or(0, |i| i + 1);
    &part[..end]
}
