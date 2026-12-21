//! The identifier fields of a volume descriptor made of a-characters and d-characters (ECMA-119 8.4.1,
//! 9.4.6 to 9.4.26).

use crate::Error;

/// The filler of a field that holds characters: a space, on a volume identified by a primary volume
/// descriptor (8.4.3.2).
const FILLER: u8 = 0x20;
/// Separator 1 (8.4.3.1).
const SEPARATOR_1: u8 = 0x2E;
/// Separator 2 (8.4.3.1).
const SEPARATOR_2: u8 = 0x3B;
/// When the first byte of a user, preparer or application field is this, the rest names a file
/// (9.4.21 to 9.4.23).
const FILE_MARK: u8 = 0x5F;

/// Which characters a field may hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CharacterSet {
    /// a-characters: positions 2/0 to 2/2, 2/5 to 2/15, 3/0 to 3/15, 4/1 to 5/10 and 5/15 of the IRV (8.4.1).
    A,
    /// d-characters: positions 3/0 to 3/9, 4/1 to 5/10 and 5/15 of the IRV (8.4.1).
    D,
    /// d-characters, separator 1 and separator 2, the set of the copyright, abstract and bibliographic
    /// file identifiers (9.4.24 to 9.4.26).
    DWithSeparators,
}

impl CharacterSet {
    /// Whether `byte` is in the set.
    #[must_use]
    pub const fn contains(self, byte: u8) -> bool {
        let d = matches!(byte, b'0'..=b'9' | b'A'..=b'Z' | b'_');
        match self {
            Self::D => d,
            Self::DWithSeparators => d || byte == SEPARATOR_1 || byte == SEPARATOR_2,
            Self::A => matches!(byte, 0x20..=0x22 | 0x25..=0x3F | b'A'..=b'Z' | b'_'),
        }
    }
}

/// The identifier fields of the primary volume descriptor that hold characters, with the set each one
/// is limited to (Table 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum IdentifierField {
    /// System identifier (9.4.6), a-characters.
    System,
    /// Volume identifier (9.4.7), d-characters.
    Volume,
    /// Volume set identifier (9.4.20), d-characters.
    VolumeSet,
    /// Publisher identifier (9.4.21), a-characters; may name a file.
    Publisher,
    /// Data preparer identifier (9.4.22), a-characters; may name a file.
    DataPreparer,
    /// Application identifier (9.4.23), a-characters; may name a file.
    Application,
    /// Copyright file identifier (9.4.24).
    Copyright,
    /// Abstract file identifier (9.4.25).
    Abstract,
    /// Bibliographic file identifier (9.4.26).
    Bibliographic,
}

impl IdentifierField {
    /// The characters the text allows in this field.
    #[must_use]
    pub const fn character_set(self) -> CharacterSet {
        match self {
            Self::System | Self::Publisher | Self::DataPreparer | Self::Application => {
                CharacterSet::A
            }
            Self::Volume | Self::VolumeSet => CharacterSet::D,
            Self::Copyright | Self::Abstract | Self::Bibliographic => CharacterSet::DWithSeparators,
        }
    }

    /// Whether a first byte of 0x5F makes the rest the identifier of a file (9.4.21 to 9.4.23).
    const fn may_name_a_file(self) -> bool {
        matches!(
            self,
            Self::Publisher | Self::DataPreparer | Self::Application
        )
    }
}

/// A fixed-length field of characters, left-justified and filled with spaces on the right (8.4.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TextField<'a> {
    raw: &'a [u8],
    set: CharacterSet,
    names_a_file: bool,
}

impl<'a> TextField<'a> {
    /// A field of `raw` bytes that the text limits to `set`.
    #[must_use]
    pub const fn new(raw: &'a [u8], set: CharacterSet) -> Self {
        Self {
            raw,
            set,
            names_a_file: false,
        }
    }

    pub(crate) const fn of(raw: &'a [u8], which: IdentifierField) -> Self {
        Self {
            raw,
            set: which.character_set(),
            names_a_file: which.may_name_a_file(),
        }
    }

    /// The field as recorded, filler included.
    #[must_use]
    pub const fn raw(&self) -> &'a [u8] {
        self.raw
    }

    /// The field without its filler: the trailing spaces are dropped, nothing else is changed or checked.
    #[must_use]
    pub fn trimmed(&self) -> &'a [u8] {
        let end = self
            .raw
            .iter()
            .rposition(|&b| b != FILLER)
            .map_or(0, |i| i + 1);
        &self.raw[..end]
    }

    /// Whether every byte is filler, which the text defines for most of these fields as "no such
    /// identification". An empty field is not specified either.
    #[must_use]
    pub fn is_unspecified(&self) -> bool {
        self.trimmed().is_empty()
    }

    /// For the publisher, data preparer and application fields: when the first byte is 0x5F, the
    /// identifier of the file in the root directory that holds the identification (9.4.21 to 9.4.23),
    /// without filler. `None` for every other field and for any other first byte.
    #[must_use]
    pub fn file_identifier(&self) -> Option<&'a [u8]> {
        if !self.names_a_file {
            return None;
        }
        self.trimmed().strip_prefix(&[FILE_MARK])
    }

    /// The field without its filler, each byte checked against the character set of the field. A reader
    /// that must accept what real writers produce calls [`trimmed`](Self::trimmed) instead.
    ///
    /// # Errors
    ///
    /// [`Error::BadCharacter`] with the position of the first byte outside the set. A space inside the
    /// text is outside the d-characters; the filler after the text is not looked at.
    pub fn validated(&self) -> Result<&'a [u8], Error> {
        let text = self.trimmed();
        match text.iter().position(|&b| !self.set.contains(b)) {
            Some(position) => Err(Error::BadCharacter { position }),
            None => Ok(text),
        }
    }
}
