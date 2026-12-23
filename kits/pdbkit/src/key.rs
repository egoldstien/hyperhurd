//! The validated names and ids a symbol file is stored under. `symsrvkit` builds every path from these types only.
//!
//! The id text form (32 hex GUID digits then the age in hex for a PDB; 8 hex `TimeDateStamp` digits then `SizeOfImage`
//! in hex for an image) is partly unconfirmed: see `symsrvkit` `docs/protocol.md` section 2.

use core::fmt;

/// Why a name or id was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyError {
    /// The file name is empty, too long, or not a bare portable file name.
    FileName,
    /// The id is not 9 to 40 hex digits.
    Id,
}

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::FileName => "not a valid symbol file name",
            Self::Id => "not a valid symbol id",
        })
    }
}

impl std::error::Error for KeyError {}

/// A bare file name, safe as a single path component on Windows and Unix.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FileName(String);

impl FileName {
    /// Validates `name`: 1 to 255 bytes of `A-Z a-z 0-9 . _ + @ # , ( ) - space`, no leading dot, no trailing dot or
    /// space, not a Windows device name.
    ///
    /// # Errors
    ///
    /// [`KeyError::FileName`] when any of those fail.
    pub fn new(name: &str) -> Result<Self, KeyError> {
        let allowed = |b: u8| b.is_ascii_alphanumeric() || b"._+@#,()- ".contains(&b);
        let stem = name
            .split('.')
            .next()
            .unwrap_or("")
            .trim_end()
            .to_ascii_lowercase();
        let device = matches!(stem.as_str(), "con" | "prn" | "aux" | "nul")
            || (stem.len() == 4
                && (stem.starts_with("com") || stem.starts_with("lpt"))
                && matches!(stem.as_bytes()[3], b'1'..=b'9'));
        if name.is_empty()
            || name.len() > 255
            || !name.bytes().all(allowed)
            || name.starts_with('.')
            || name.ends_with(['.', ' '])
            || device
        {
            return Err(KeyError::FileName);
        }
        Ok(Self(name.to_owned()))
    }

    /// The name as given.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The lower-cased form, used wherever two spellings must be the same key.
    #[must_use]
    pub fn folded(&self) -> String {
        self.0.to_ascii_lowercase()
    }
}

/// A symbol id, held upper-cased.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SymbolId(String);

impl SymbolId {
    /// Validates 9 to 40 hex digits and canonicalises to upper case.
    ///
    /// # Errors
    ///
    /// [`KeyError::Id`] otherwise.
    pub fn new(id: &str) -> Result<Self, KeyError> {
        if !(9..=40).contains(&id.len()) || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(KeyError::Id);
        }
        Ok(Self(id.to_ascii_uppercase()))
    }

    /// The canonical text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// What identifies one symbol file.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SymbolKey {
    /// The file name.
    pub file: FileName,
    /// The id.
    pub id: SymbolId,
}

#[cfg(test)]
mod tests {
    use super::{FileName, SymbolId};

    #[test]
    fn hostile_names_are_refused() {
        for bad in [
            "", ".", "..", ".a", "a.", "a ", "a/b", "a\\b", "c:x", "a.pdb:s", "CON", "nul.pdb",
            "Com1", "é",
        ] {
            assert!(FileName::new(bad).is_err(), "{bad:?}");
        }
        assert!(FileName::new("ntkrnlmp.pdb").is_ok());
        assert!(FileName::new("console.pdb").is_ok());
    }

    #[test]
    fn ids_are_bounded_hex_and_case_folded() {
        assert_eq!(SymbolId::new("abcdef012").unwrap().as_str(), "ABCDEF012");
        assert!(SymbolId::new("12345678").is_err());
        assert!(SymbolId::new(&"a".repeat(41)).is_err());
        assert!(SymbolId::new("12345678g").is_err());
    }
}
