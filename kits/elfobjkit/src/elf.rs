//! The reader over a whole file: header, tables, section and segment bytes, names, groups and compression headers.

use crate::error::{Error, Violation};
use crate::header::{Header, Table};
use crate::ident::{Class, Data};
use crate::limits::Limits;
use crate::phdr::{
    PT_DYNAMIC, PT_INTERP, PT_LOAD, PT_NULL, PT_PHDR, ProgramHeader, ProgramHeaders,
};
use crate::rd::{Rd, range};
use crate::shdr::{
    SHF_COMPRESSED, SHT_DYNAMIC, SHT_GROUP, SHT_NOBITS, SHT_NULL, SHT_STRTAB, SectionHeader,
    SectionHeaders,
};
use crate::strtab::{lookup, terminated_len};
use std::sync::OnceLock;

/// A parsed compression header and the compressed bytes that follow it (E14). Nothing is decompressed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Compression<'a> {
    /// `ch_type`: 1 is zlib.
    pub ch_type: u32,
    /// `ch_size`: the uncompressed size the file claims; it never sizes anything here.
    pub size: u64,
    /// `ch_addralign`.
    pub addralign: u64,
    /// The bytes after the compression header, to the end of the section.
    pub data: &'a [u8],
}

impl Compression<'_> {
    /// `"ZLIB"` for `ch_type` 1 (E14).
    #[must_use]
    pub const fn type_name(&self) -> Option<&'static str> {
        if self.ch_type == 1 {
            Some("ZLIB")
        } else {
            None
        }
    }
}

/// A section group (E15): the flag word and the member section indices, read lazily.
#[derive(Debug, Clone, Copy)]
pub struct Group<'a> {
    /// The flag word (`GRP_COMDAT` is 0x1; the mask bits are kept).
    pub flags: u32,
    members: &'a [u8],
    data: Data,
}

impl Group<'_> {
    /// Whether `GRP_COMDAT` is set.
    #[must_use]
    pub const fn is_comdat(&self) -> bool {
        self.flags & 1 != 0
    }

    /// Number of member section indices.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.members.len() / 4
    }

    /// Whether the group has no members.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.members.is_empty()
    }

    /// Member `i` (a section header index), or `None` past the end.
    #[must_use]
    pub fn member(&self, i: usize) -> Option<u32> {
        let off = i.checked_mul(4)?;
        Rd {
            b: self.members,
            data: self.data,
        }
        .u32(off)
        .ok()
    }

    /// All members in order.
    pub fn iter(&self) -> impl Iterator<Item = u32> + '_ {
        (0..self.len()).map_while(|i| self.member(i))
    }
}

/// A parsed ELF file borrowing the caller's bytes. Parsing reads the header only; each table is located (and checked
/// against the buffer and the caps) once, and a table that cannot be located gives its error when it is asked for, so
/// a damaged program header table does not hide the sections.
#[derive(Debug, Clone)]
pub struct Elf<'a> {
    pub(crate) bytes: &'a [u8],
    /// The ELF header.
    pub header: Header,
    pub(crate) limits: Limits,
    program: Result<Option<Table>, Error>,
    sections: Result<Option<Table>, Error>,
    names: Result<Option<u32>, Error>,
    /// `terminated_len` of the section name table, found at the first name lookup and kept.
    names_end: OnceLock<usize>,
    /// For each `sh_link` value, the index of the first `SHT_SYMTAB_SHNDX` section naming it; built at the first symbol
    /// table request so each later one is a lookup (at most one entry per section header).
    pub(crate) shndx_links: OnceLock<std::collections::BTreeMap<u32, u64>>,
}

impl<'a> Elf<'a> {
    /// Parses with the default caps.
    ///
    /// # Errors
    ///
    /// Any error of [`Header::parse`].
    pub fn parse(bytes: &'a [u8]) -> Result<Self, Error> {
        Self::parse_with(bytes, &Limits::default())
    }

    /// Parses with the caller's caps.
    ///
    /// # Errors
    ///
    /// Any error of [`Header::parse`]; table errors are returned when the table is asked for.
    pub fn parse_with(bytes: &'a [u8], limits: &Limits) -> Result<Self, Error> {
        let header = Header::parse(bytes)?;
        Ok(Self {
            bytes,
            program: header.program_table(bytes, limits),
            sections: header.section_table(bytes, limits),
            names: header.section_names_index(bytes, limits),
            header,
            limits: *limits,
            names_end: OnceLock::new(),
            shndx_links: OnceLock::new(),
        })
    }

    /// The caps this reader was built with.
    #[must_use]
    pub const fn limits(&self) -> &Limits {
        &self.limits
    }

    /// The program header table (empty when the file has none).
    ///
    /// # Errors
    ///
    /// The error from locating the table: too many entries, a small entry size, or a table outside the buffer.
    pub fn program_headers(&self) -> Result<ProgramHeaders<'a>, Error> {
        let t = self.program.clone()?;
        Ok(ProgramHeaders::new(
            self.bytes,
            t,
            self.header.ident.class,
            self.header.ident.data,
        ))
    }

    /// The section header table (empty when the file has none).
    ///
    /// # Errors
    ///
    /// The error from locating the table: too many entries, a small entry size, or a table outside the buffer.
    pub fn section_headers(&self) -> Result<SectionHeaders<'a>, Error> {
        let t = self.sections.clone()?;
        Ok(SectionHeaders::new(
            self.bytes,
            t,
            self.header.ident.class,
            self.header.ident.data,
        ))
    }

    /// The bytes of a segment in the file: `p_offset .. p_offset + p_filesz`.
    ///
    /// # Errors
    ///
    /// [`Error::OutOfBounds`] when the range leaves the buffer or overflows.
    pub fn segment_bytes(&self, ph: &ProgramHeader) -> Result<&'a [u8], Error> {
        range("segment", self.bytes, ph.offset, ph.filesz)
    }

    /// The path of the program interpreter: the bytes of the first `PT_INTERP` segment up to its first NUL.
    ///
    /// # Errors
    ///
    /// The errors of [`Elf::program_headers`] and [`Elf::segment_bytes`], and [`Error::Unterminated`] when the segment
    /// holds no NUL.
    pub fn interp(&self) -> Result<Option<&'a [u8]>, Error> {
        let phs = self.program_headers()?;
        let Some(ph) = phs.iter().find(|p| p.p_type == PT_INTERP) else {
            return Ok(None);
        };
        let seg = self.segment_bytes(&ph)?;
        // An empty segment is an empty path (real files have them), not a missing terminator.
        if seg.is_empty() {
            return Ok(Some(seg));
        }
        let end = seg
            .iter()
            .position(|&b| b == 0)
            .ok_or(Error::Unterminated {
                what: "interpreter path",
            })?;
        Ok(Some(&seg[..end]))
    }

    /// The file bytes of a section. `SHT_NOBITS` and `SHT_NULL` sections have none (E9, E10); their offsets are never
    /// checked.
    ///
    /// # Errors
    ///
    /// [`Error::OutOfBounds`] when `sh_offset + sh_size` leaves the buffer or overflows.
    pub fn section_bytes(&self, sh: &SectionHeader) -> Result<&'a [u8], Error> {
        if sh.has_no_file_bytes() {
            return Ok(&[]);
        }
        range("section", self.bytes, sh.offset, sh.size)
    }

    /// The name of a section, from the string table `e_shstrndx` designates (E9, E17). `None` when the file has no
    /// name table; `sh_name` 0 is the empty name. The table's type is not required to be `SHT_STRTAB`: names are read
    /// from whatever section is designated, and [`Elf::violations`] reports it.
    ///
    /// # Errors
    ///
    /// The errors of locating the tables and names, of reading the name table's bytes, and
    /// [`Error::BadStringIndex`], [`Error::Unterminated`] or [`Error::NameTooLong`] for the string itself.
    pub fn section_name(&self, sh: &SectionHeader) -> Result<Option<&'a [u8]>, Error> {
        let Some(idx) = self.names.clone()? else {
            return Ok(None);
        };
        let sections = self.section_headers()?;
        let strtab = sections.get(u64::from(idx)).ok_or(Error::IndexOutOfRange {
            what: "section name table",
            index: u64::from(idx),
            count: sections.len(),
        })?;
        let table = self.section_bytes(&strtab)?;
        let end = *self.names_end.get_or_init(|| terminated_len(table));
        lookup(table, end, u64::from(sh.name), self.limits.max_name_len).map(Some)
    }

    /// The linked section's index for `sh` (E13): `Some` only when its type says `sh_link` is a section index, the value
    /// is not `SHN_UNDEF` and is below the section count.
    #[must_use]
    pub fn linked_section(&self, sh: &SectionHeader) -> Option<u32> {
        let count = self.section_count();
        (sh.link_is_section() && sh.link != 0 && u64::from(sh.link) < count).then_some(sh.link)
    }

    /// The `sh_info` section index for `sh` (E13), under the same rule as [`Elf::linked_section`].
    #[must_use]
    pub fn info_section(&self, sh: &SectionHeader) -> Option<u32> {
        let count = self.section_count();
        (sh.info_is_section() && sh.info != 0 && u64::from(sh.info) < count).then_some(sh.info)
    }

    fn section_count(&self) -> u64 {
        self.sections
            .as_ref()
            .ok()
            .and_then(Option::as_ref)
            .map_or(0, |t| t.count)
    }

    /// The compression header and compressed bytes of a `SHF_COMPRESSED` section; `None` for other sections (E14).
    ///
    /// # Errors
    ///
    /// [`Error::OutOfBounds`] for the section bytes and [`Error::Truncated`] when they are shorter than the header
    /// (12 bytes in ELF32, 24 in ELF64).
    pub fn compression(&self, sh: &SectionHeader) -> Result<Option<Compression<'a>>, Error> {
        if sh.flags & SHF_COMPRESSED == 0 || sh.sh_type == SHT_NOBITS {
            return Ok(None);
        }
        let bytes = self.section_bytes(sh)?;
        let r = Rd {
            b: bytes,
            data: self.header.ident.data,
        };
        let (size, addralign, hdr_len) = match self.header.ident.class {
            Class::Elf32 => (u64::from(r.u32(4)?), u64::from(r.u32(8)?), 12),
            Class::Elf64 => (r.u64(8)?, r.u64(16)?, 24),
        };
        Ok(Some(Compression {
            ch_type: r.u32(0)?,
            size,
            addralign,
            data: &bytes[hdr_len..],
        }))
    }

    /// The flag word and members of a `SHT_GROUP` section; `None` for other sections (E15).
    ///
    /// # Errors
    ///
    /// [`Error::OutOfBounds`] for the section bytes and [`Error::BadSize`] when the size is under 4 or not a multiple
    /// of 4.
    pub fn group(&self, sh: &SectionHeader) -> Result<Option<Group<'a>>, Error> {
        if sh.sh_type != SHT_GROUP {
            return Ok(None);
        }
        let bytes = self.section_bytes(sh)?;
        if bytes.len() < 4 || bytes.len() % 4 != 0 {
            return Err(Error::BadSize {
                what: "section group",
                size: bytes.len() as u64,
                multiple: 4,
            });
        }
        let data = self.header.ident.data;
        let flags = Rd { b: bytes, data }.u32(0)?;
        Ok(Some(Group {
            flags,
            members: &bytes[4..],
            data,
        }))
    }

    /// Every rule of the gABI the file does not follow, as far as the tables can be read: the header's, the program
    /// header rules (E22), section header 0 and link ranges (E12, E13), the type of the section-name table (E17) and
    /// overlapping section bytes (E9). What cannot be read, and so was not checked, is named too: a header table, the
    /// name table's index, a section's or segment's bytes, or a dynamic array above the cap.
    #[must_use]
    pub fn violations(&self) -> Vec<Violation> {
        let mut v = self.header.violations();
        if let Ok(Some(t)) = &self.sections {
            v.extend(t.violations.iter().copied());
        }
        match self.program_headers() {
            Ok(phs) => {
                program_rules(&phs, &mut v);
                for (index, ph) in (0u64..).zip(phs.iter()) {
                    if ph.p_type != PT_NULL && ph.filesz > 0 && self.segment_bytes(&ph).is_err() {
                        v.push(Violation::SegmentUnreadable { index });
                    }
                }
            }
            Err(_) => v.push(Violation::ProgramHeaderTableUnreadable),
        }
        match self.section_headers() {
            Ok(shs) => {
                self.section_rules(&shs, &mut v);
                self.name_table_rules(&shs, &mut v);
            }
            // The name table's index cannot be checked without the table, so it is not reported separately.
            Err(_) => v.push(Violation::SectionHeaderTableUnreadable),
        }
        v.extend(self.string_table_violations());
        v.extend(self.symbol_violations());
        v.extend(self.relocation_violations());
        v.extend(self.dynamic_violations());
        v
    }

    fn name_table_rules(&self, shs: &SectionHeaders<'_>, v: &mut Vec<Violation>) {
        match self.names {
            Ok(Some(index)) => {
                let section = u64::from(index);
                if let Some(sh) = shs.get(section) {
                    if sh.sh_type != SHT_STRTAB {
                        v.push(Violation::SectionNameTableNotStringTable {
                            section,
                            sh_type: sh.sh_type,
                        });
                    }
                }
            }
            Ok(None) => {}
            Err(_) => v.push(Violation::SectionNameTableUnreadable),
        }
    }

    fn section_rules(&self, shs: &SectionHeaders<'_>, v: &mut Vec<Violation>) {
        let count = shs.len();
        // (start, end, index) of every section that occupies file bytes.
        let mut spans: Vec<(u64, u64, u64)> = Vec::new();
        for (i, sh) in (0u64..).zip(shs.iter()) {
            if i == 0 && (sh.sh_type != SHT_NULL || sh.info != 0) {
                v.push(Violation::Index0NotNull);
            }
            if sh.link_is_section() && u64::from(sh.link) >= count {
                v.push(Violation::LinkOutOfRange {
                    section: i,
                    link: sh.link,
                });
            }
            if sh.info_is_section() && u64::from(sh.info) >= count {
                v.push(Violation::InfoOutOfRange {
                    section: i,
                    info: sh.info,
                });
            }
            if sh.sh_type == SHT_DYNAMIC
                && u64::from(sh.link) < count
                && shs
                    .get(u64::from(sh.link))
                    .is_none_or(|l| l.sh_type != SHT_STRTAB)
            {
                v.push(Violation::DynamicLinkNotStringTable {
                    section: i,
                    link: sh.link,
                });
            }
            if sh.size > 0 && self.section_bytes(&sh).is_err() {
                v.push(Violation::SectionUnreadable { section: i });
            }
            if !sh.has_no_file_bytes() && sh.size > 0 {
                spans.push((sh.offset, sh.offset.saturating_add(sh.size), i));
            }
        }
        let headers = self.fixed_ranges();
        for &(start, end, i) in &spans {
            for (what, hs, he) in headers.iter().flatten() {
                if start < *he && *hs < end {
                    v.push(Violation::SectionOverlapsHeader { section: i, what });
                }
            }
        }
        spans.sort_unstable();
        let mut reach: Option<(u64, u64)> = None; // (furthest end, its section)
        for &(start, end, i) in &spans {
            match reach {
                Some((max_end, holder)) if start < max_end => {
                    v.push(Violation::SectionOverlap { a: holder, b: i });
                    if end > max_end {
                        reach = Some((end, i));
                    }
                }
                Some((max_end, _)) if end <= max_end => {}
                _ => reach = Some((end, i)),
            }
        }
    }

    /// The byte ranges of the ELF header and the two header tables, as `(name, start, end)`.
    fn fixed_ranges(&self) -> [Option<(&'static str, u64, u64)>; 3] {
        let table = |what: &'static str, t: &Result<Option<Table>, Error>| {
            t.as_ref().ok().and_then(Option::as_ref).and_then(|t| {
                let len = t.count.checked_mul(u64::from(t.entsize))?;
                Some((what, t.offset, t.offset.checked_add(len)?))
            })
        };
        [
            Some(("ELF header", 0, u64::from(self.header.header_size()))),
            table("program header table", &self.program),
            table("section header table", &self.sections),
        ]
    }
}

/// The program header rules of E22, reported against the table order.
fn program_rules(phs: &ProgramHeaders<'_>, v: &mut Vec<Violation>) {
    let (mut seen_load, mut last_vaddr) = (false, 0u64);
    let (mut seen_interp, mut seen_phdr) = (false, false);
    for (index, ph) in (0u64..).zip(phs.iter()) {
        if ph.filesz == 0 {
            match ph.p_type {
                PT_INTERP => v.push(Violation::EmptyInterpSegment { index }),
                PT_DYNAMIC => v.push(Violation::EmptyDynamicSegment { index }),
                _ => {}
            }
        }
        match ph.p_type {
            PT_LOAD => {
                if ph.filesz > ph.memsz {
                    v.push(Violation::FileSizeAboveMemSize { index });
                }
                if seen_load && ph.vaddr < last_vaddr {
                    v.push(Violation::LoadNotAscending { index });
                }
                (seen_load, last_vaddr) = (true, ph.vaddr);
                let a = ph.align;
                if a > 1 {
                    if a & (a - 1) != 0 {
                        v.push(Violation::BadAlign { index });
                    } else if ph.vaddr & (a - 1) != ph.offset & (a - 1) {
                        v.push(Violation::AlignNotCongruent { index });
                    }
                }
            }
            PT_INTERP => {
                if seen_interp {
                    v.push(Violation::InterpRepeated { index });
                }
                if seen_load {
                    v.push(Violation::InterpAfterLoad { index });
                }
                seen_interp = true;
            }
            PT_PHDR => {
                if seen_phdr {
                    v.push(Violation::PhdrRepeated { index });
                }
                if seen_load {
                    v.push(Violation::PhdrAfterLoad { index });
                }
                seen_phdr = true;
            }
            _ => {}
        }
        if ph.p_type != PT_LOAD && ph.align > 1 && ph.align & (ph.align - 1) != 0 {
            v.push(Violation::BadAlign { index });
        }
    }
}
