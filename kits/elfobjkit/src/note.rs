//! Note sections and segments (E23). M3.
//!
//! A note is three words (`namesz`, `descsz`, `type`), then the name, the descriptor and padding. The three header words
//! are read as 4-byte words in the file's byte order in both classes (the gABI figure draws them as single words;
//! `docs/sources.md` A3). The gABI text pads so that the **descriptor** and the **next entry** are aligned, so the name
//! and the descriptor sizes are not rounded up on their own: with offsets measured from the start of the walked bytes,
//!
//! `desc_at = up(start + 12 + namesz)` and `next = up(desc_at + descsz)`,
//!
//! where `up` rounds up to the padding unit. With a unit of 8 the descriptor of a note named `"GNU"` is therefore at
//! offset 16. The unit is a setting ([`NotePadding`]); by default it is taken from the alignment the section or segment
//! declares (`docs/sources.md`, "Real files"). The descriptor is returned raw and never interpreted; the Linux and GNU
//! note types are not in the corpus.

use crate::elf::Elf;
use crate::error::Error;
use crate::ident::{Class, Data};
use crate::phdr::{PT_NOTE, ProgramHeader};
use crate::rd::Rd;
use crate::shdr::{SHT_NOTE, SectionHeader};

/// Bytes of the three header words of a note (E23): `namesz`, `descsz`, `type`.
pub const NOTE_HEADER_LEN: u64 = 12;

/// Which unit the descriptor and the next note are aligned to (E23, A3). The offsets are those of the module
/// documentation whichever unit is chosen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NotePadding {
    /// The declared alignment: 8 when the section's `sh_addralign` or the segment's `p_align` is 8, and 4 otherwise.
    /// Raw bytes ([`Elf::notes`]) declare nothing, so there it is 4. The default.
    #[default]
    Declared,
    /// The gABI text's choice by class: 4 bytes in an ELF32 object, 8 bytes in an ELF64 one. Real ELF64 files often
    /// declare 4 and pad to 4, so this misreads many of them (`docs/sources.md`, "Real files", A3).
    Gabi,
    /// 4 bytes, whatever the class and the declared alignment.
    Bytes4,
    /// 8 bytes, whatever the class and the declared alignment.
    Bytes8,
}

impl NotePadding {
    /// The padding unit in bytes for a file of `class` and a declared alignment of `declared` (`sh_addralign` or
    /// `p_align`; 0 when there is none).
    #[must_use]
    pub const fn unit(self, class: Class, declared: u64) -> u64 {
        match (self, class) {
            (Self::Declared, _) => {
                if declared == 8 {
                    8
                } else {
                    4
                }
            }
            (Self::Bytes4, _) | (Self::Gabi, Class::Elf32) => 4,
            (Self::Bytes8, _) | (Self::Gabi, Class::Elf64) => 8,
        }
    }
}

/// One note: the owner name without its NUL, the raw descriptor and the type word (E23).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Note<'a> {
    /// The name with one trailing NUL removed when `namesz` ends in one; empty when `namesz` is 0 (no name). A name
    /// that does not end in NUL is returned as it is.
    pub name: &'a [u8],
    /// The descriptor: exactly `descsz` bytes, never interpreted.
    pub desc: &'a [u8],
    /// The `type` word, interpreted only together with the name.
    pub note_type: u32,
}

/// A walk over the notes of one section or segment. Yields `Err` once and then ends when a note cannot be read; it
/// always terminates, advancing at least [`NOTE_HEADER_LEN`] bytes per note and at most `Limits::max_notes` notes.
#[derive(Debug, Clone)]
pub struct Notes<'a> {
    bytes: &'a [u8],
    pos: u64,
    data: Data,
    unit: u64,
    seen: u64,
    cap: u64,
    done: bool,
}

impl<'a> Notes<'a> {
    /// Walks `bytes` (the contents of a note section or segment) with the given padding unit in bytes (4 and 8 are the
    /// units of [`NotePadding`]; 0 is treated as 4) and note cap. Offsets are aligned relative to the start of `bytes`.
    #[must_use]
    pub const fn new(bytes: &'a [u8], data: Data, unit: u64, cap: u64) -> Self {
        Self {
            bytes,
            pos: 0,
            data,
            unit: if unit == 0 { 4 } else { unit },
            seen: 0,
            cap,
            done: false,
        }
    }

    fn fail(&mut self, e: Error) -> Result<Note<'a>, Error> {
        self.done = true;
        Err(e)
    }

    fn oob(&self, what: &'static str, offset: u64, len: u64) -> Error {
        Error::OutOfBounds {
            what,
            offset,
            len,
            file_len: self.bytes.len() as u64,
        }
    }

    /// Rounds `n` up to the unit in checked `u64`.
    fn pad(&self, n: u64) -> Option<u64> {
        let m = self.unit.checked_sub(1)?;
        n.checked_add(m).map(|v| v - v % self.unit)
    }

    /// The bytes `from .. from + len` of the walked bytes, `None` when they leave it.
    fn slice(&self, from: u64, len: u64) -> Option<&'a [u8]> {
        let end = from.checked_add(len)?;
        self.bytes
            .get(usize::try_from(from).ok()?..usize::try_from(end).ok()?)
    }
}

impl<'a> Iterator for Notes<'a> {
    type Item = Result<Note<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        let total = self.bytes.len() as u64;
        let start = self.pos;
        let remaining = total.saturating_sub(start);
        if remaining == 0 {
            self.done = true;
            return None;
        }
        if self.seen >= self.cap {
            return Some(self.fail(Error::TooMany {
                what: "notes",
                count: self.seen.saturating_add(1),
                cap: self.cap,
            }));
        }
        if remaining < NOTE_HEADER_LEN {
            return Some(self.fail(Error::Truncated {
                need: NOTE_HEADER_LEN,
                have: remaining,
            }));
        }
        let Some(head) = self.slice(start, NOTE_HEADER_LEN) else {
            return Some(self.fail(self.oob("note header", start, NOTE_HEADER_LEN)));
        };
        let r = Rd {
            b: head,
            data: self.data,
        };
        let (Ok(namesz), Ok(descsz), Ok(note_type)) = (r.u32(0), r.u32(4), r.u32(8)) else {
            return Some(self.fail(self.oob("note header", start, NOTE_HEADER_LEN)));
        };
        let (namesz, descsz) = (u64::from(namesz), u64::from(descsz));
        let name_at = start + NOTE_HEADER_LEN;
        let Some(name) = self.slice(name_at, namesz) else {
            return Some(self.fail(self.oob("note name", name_at, namesz)));
        };
        // The descriptor starts at the first aligned offset after the name; every sum is checked.
        let Some(desc_at) = name_at.checked_add(namesz).and_then(|end| self.pad(end)) else {
            return Some(self.fail(self.oob("note name", name_at, namesz)));
        };
        // An empty descriptor needs no padding before it: the last note may end right after its name.
        let Some(desc) = self.slice(desc_at.min(total), descsz) else {
            return Some(self.fail(self.oob("note descriptor", desc_at, descsz)));
        };
        // The padding after the descriptor may run past the end (the last note may be unpadded); only bytes the walk
        // can use are advanced over, so the position never leaves the buffer.
        let Some(next) = desc_at.checked_add(descsz).and_then(|end| self.pad(end)) else {
            return Some(self.fail(self.oob("note descriptor", desc_at, descsz)));
        };
        self.pos = next.min(total);
        self.seen += 1;
        let name = match name.split_last() {
            Some((0, rest)) => rest,
            _ => name,
        };
        Some(Ok(Note {
            name,
            desc,
            note_type,
        }))
    }
}

impl<'a> Elf<'a> {
    /// A walk over the notes in `bytes` (the contents of a `SHT_NOTE` section or `PT_NOTE` segment), in this file's byte
    /// order, padded as `padding` says and capped by this reader's `Limits::max_notes`. There is no declared alignment
    /// to consult here: [`NotePadding::Declared`] means 4, so pass [`NotePadding::Bytes8`] for 8-byte aligned notes.
    #[must_use]
    pub const fn notes(&self, bytes: &'a [u8], padding: NotePadding) -> Notes<'a> {
        self.notes_declared(bytes, padding, 0)
    }

    const fn notes_declared(
        &self,
        bytes: &'a [u8],
        padding: NotePadding,
        declared: u64,
    ) -> Notes<'a> {
        Notes::new(
            bytes,
            self.header.ident.data,
            padding.unit(self.header.ident.class, declared),
            self.limits.max_notes,
        )
    }

    /// The notes of a `SHT_NOTE` section padded to its declared alignment ([`NotePadding::Declared`]);
    /// `None` for other sections (E23).
    ///
    /// # Errors
    ///
    /// [`Error::OutOfBounds`] when the section's bytes leave the buffer. Errors inside the walk come from the iterator.
    pub fn section_notes(&self, sh: &SectionHeader) -> Result<Option<Notes<'a>>, Error> {
        self.section_notes_with(sh, NotePadding::default())
    }

    /// As [`Elf::section_notes`] with the padding unit chosen by the caller.
    ///
    /// # Errors
    ///
    /// As [`Elf::section_notes`].
    pub fn section_notes_with(
        &self,
        sh: &SectionHeader,
        padding: NotePadding,
    ) -> Result<Option<Notes<'a>>, Error> {
        if sh.sh_type != SHT_NOTE {
            return Ok(None);
        }
        let bytes = self.section_bytes(sh)?;
        Ok(Some(self.notes_declared(bytes, padding, sh.addralign)))
    }

    /// The notes of a `PT_NOTE` segment padded to its declared alignment ([`NotePadding::Declared`]);
    /// `None` for other segments (E23).
    ///
    /// # Errors
    ///
    /// [`Error::OutOfBounds`] when the segment's bytes leave the buffer. Errors inside the walk come from the iterator.
    pub fn segment_notes(&self, ph: &ProgramHeader) -> Result<Option<Notes<'a>>, Error> {
        self.segment_notes_with(ph, NotePadding::default())
    }

    /// As [`Elf::segment_notes`] with the padding unit chosen by the caller.
    ///
    /// # Errors
    ///
    /// As [`Elf::segment_notes`].
    pub fn segment_notes_with(
        &self,
        ph: &ProgramHeader,
        padding: NotePadding,
    ) -> Result<Option<Notes<'a>>, Error> {
        if ph.p_type != PT_NOTE {
            return Ok(None);
        }
        let bytes = self.segment_bytes(ph)?;
        Ok(Some(self.notes_declared(bytes, padding, ph.align)))
    }
}
