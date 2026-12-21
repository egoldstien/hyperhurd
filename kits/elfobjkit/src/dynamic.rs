//! The dynamic section and the `SysV` hash table (E25, E26). M3.
//!
//! Dynamic entries are 8 bytes in ELF32 and 16 in ELF64 (E2, derived): a signed tag and a value that is an integer or an
//! address. The walk ends at the first `DT_NULL`, or at the end of the bytes (reported, never refused), and never passes
//! the cap in [`Limits`](crate::Limits). Addresses in the table are **virtual** (E25); they are mapped to file offsets
//! through the `PT_LOAD` segments, with checked arithmetic, only when a string table or hash table is read.

use crate::elf::Elf;
use crate::error::{Error, Violation};
use crate::ident::{Class, Data};
use crate::phdr::{PT_DYNAMIC, PT_LOAD, ProgramHeader};
use crate::rd::{Rd, range};
use crate::shdr::{SHT_DYNAMIC, SHT_HASH, SectionHeader};
use crate::strtab::{lookup, terminated_len};

/// `DT_NULL`: ends the array (E25).
pub const DT_NULL: i64 = 0;
/// `DT_NEEDED`: string table offset of a needed library's name.
pub const DT_NEEDED: i64 = 1;
/// `DT_PLTRELSZ`: size in bytes of the relocation entries of the procedure linkage table.
pub const DT_PLTRELSZ: i64 = 2;
/// `DT_PLTGOT`: an address associated with the procedure linkage table or the global offset table.
pub const DT_PLTGOT: i64 = 3;
/// `DT_HASH`: address of the symbol hash table.
pub const DT_HASH: i64 = 4;
/// `DT_STRTAB`: address of the string table.
pub const DT_STRTAB: i64 = 5;
/// `DT_SYMTAB`: address of the symbol table.
pub const DT_SYMTAB: i64 = 6;
/// `DT_RELA`: address of a relocation table with explicit addends.
pub const DT_RELA: i64 = 7;
/// `DT_RELASZ`: size in bytes of the `DT_RELA` table.
pub const DT_RELASZ: i64 = 8;
/// `DT_RELAENT`: size in bytes of one `DT_RELA` entry.
pub const DT_RELAENT: i64 = 9;
/// `DT_STRSZ`: size in bytes of the string table.
pub const DT_STRSZ: i64 = 10;
/// `DT_SYMENT`: size in bytes of one symbol table entry.
pub const DT_SYMENT: i64 = 11;
/// `DT_INIT`: address of the initialisation function.
pub const DT_INIT: i64 = 12;
/// `DT_FINI`: address of the termination function.
pub const DT_FINI: i64 = 13;
/// `DT_SONAME`: string table offset of the shared object's name.
pub const DT_SONAME: i64 = 14;
/// `DT_RPATH`: string table offset of a search path (level 2, superseded by `DT_RUNPATH`).
pub const DT_RPATH: i64 = 15;
/// `DT_SYMBOLIC`: presence only (level 2).
pub const DT_SYMBOLIC: i64 = 16;
/// `DT_REL`: address of a relocation table with implicit addends.
pub const DT_REL: i64 = 17;
/// `DT_RELSZ`: size in bytes of the `DT_REL` table.
pub const DT_RELSZ: i64 = 18;
/// `DT_RELENT`: size in bytes of one `DT_REL` entry.
pub const DT_RELENT: i64 = 19;
/// `DT_PLTREL`: whether the procedure linkage table uses `DT_REL` or `DT_RELA`.
pub const DT_PLTREL: i64 = 20;
/// `DT_DEBUG`: contents not specified.
pub const DT_DEBUG: i64 = 21;
/// `DT_TEXTREL`: presence only (level 2).
pub const DT_TEXTREL: i64 = 22;
/// `DT_JMPREL`: address of the relocation entries of the procedure linkage table.
pub const DT_JMPREL: i64 = 23;
/// `DT_BIND_NOW`: presence only (level 2).
pub const DT_BIND_NOW: i64 = 24;
/// `DT_INIT_ARRAY`: address of the array of initialisation function pointers.
pub const DT_INIT_ARRAY: i64 = 25;
/// `DT_FINI_ARRAY`: address of the array of termination function pointers.
pub const DT_FINI_ARRAY: i64 = 26;
/// `DT_INIT_ARRAYSZ`: size in bytes of that array.
pub const DT_INIT_ARRAYSZ: i64 = 27;
/// `DT_FINI_ARRAYSZ`: size in bytes of that array.
pub const DT_FINI_ARRAYSZ: i64 = 28;
/// `DT_RUNPATH`: string table offset of a search path.
pub const DT_RUNPATH: i64 = 29;
/// `DT_FLAGS`: the `DF_*` flag word.
pub const DT_FLAGS: i64 = 30;
/// `DT_ENCODING`: the gABI table prints 32 for this **and** for [`DT_PREINIT_ARRAY`] (A2, `docs/sources.md`). The number
/// is a real tag (`PREINIT_ARRAY`) and also the lower bound of the range that follows the even and odd rule.
pub const DT_ENCODING: i64 = 32;
/// `DT_PREINIT_ARRAY`: address of the array of pre-initialisation function pointers. Same number as [`DT_ENCODING`]
/// (A2); this crate names tag 32 `PREINIT_ARRAY`.
pub const DT_PREINIT_ARRAY: i64 = 32;
/// `DT_PREINIT_ARRAYSZ`: size in bytes of that array.
pub const DT_PREINIT_ARRAYSZ: i64 = 33;
/// `DT_SYMTAB_SHNDX`: address of the `SHT_SYMTAB_SHNDX` section of the dynamic symbol table.
pub const DT_SYMTAB_SHNDX: i64 = 34;
/// `DT_LOOS`: first operating-system-specific tag.
pub const DT_LOOS: i64 = 0x6000_000D;
/// `DT_HIOS`: last operating-system-specific tag.
pub const DT_HIOS: i64 = 0x6fff_f000;
/// `DT_LOPROC`: first processor-specific tag.
pub const DT_LOPROC: i64 = 0x7000_0000;
/// `DT_HIPROC`: last processor-specific tag.
pub const DT_HIPROC: i64 = 0x7fff_ffff;

/// `DF_ORIGIN`.
pub const DF_ORIGIN: u64 = 0x1;
/// `DF_SYMBOLIC`.
pub const DF_SYMBOLIC: u64 = 0x2;
/// `DF_TEXTREL`.
pub const DF_TEXTREL: u64 = 0x4;
/// `DF_BIND_NOW`.
pub const DF_BIND_NOW: u64 = 0x8;
/// `DF_STATIC_TLS`.
pub const DF_STATIC_TLS: u64 = 0x10;

/// The `DF_*` bits the gABI names (E25).
const NAMED_DF: [(u64, &str); 5] = [
    (DF_ORIGIN, "ORIGIN"),
    (DF_SYMBOLIC, "SYMBOLIC"),
    (DF_TEXTREL, "TEXTREL"),
    (DF_BIND_NOW, "BIND_NOW"),
    (DF_STATIC_TLS, "STATIC_TLS"),
];

/// `STN_UNDEF`: the chain terminator of the hash table (E26).
pub const STN_UNDEF: u32 = 0;

/// How a tag's `d_un` is to be read (E25).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TagKind {
    /// `d_val`, an integer (an odd tag in the rule's ranges: "`d_val` or neither").
    Value,
    /// `d_ptr`, a virtual address (an even tag in the rule's ranges).
    Address,
    /// The table says the value is ignored (`DT_NULL`, `DT_SYMBOLIC`, `DT_TEXTREL`, `DT_BIND_NOW`).
    Ignored,
    /// No rule applies: tag 31, the tags between `DT_HIOS` and `DT_LOPROC`, and everything outside the ranges.
    Unspecified,
}

/// The kind of `tag` (E25): the table for tags 0 to 34 (31 is not in it), the even and odd rule from `DT_ENCODING` to
/// `DT_HIOS` and from `DT_LOPROC` to `DT_HIPROC`, and [`TagKind::Unspecified`] elsewhere.
#[must_use]
pub const fn tag_kind(tag: i64) -> TagKind {
    match tag {
        DT_NULL | DT_SYMBOLIC | DT_TEXTREL | DT_BIND_NOW => TagKind::Ignored,
        DT_NEEDED | DT_PLTRELSZ | DT_RELASZ | DT_RELAENT | DT_STRSZ | DT_SYMENT | DT_SONAME
        | DT_RPATH | DT_RELSZ | DT_RELENT | DT_PLTREL | DT_INIT_ARRAYSZ | DT_FINI_ARRAYSZ
        | DT_RUNPATH | DT_FLAGS => TagKind::Value,
        DT_PLTGOT | DT_HASH | DT_STRTAB | DT_SYMTAB | DT_RELA | DT_INIT | DT_FINI | DT_REL
        | DT_DEBUG | DT_JMPREL | DT_INIT_ARRAY | DT_FINI_ARRAY => TagKind::Address,
        // From here the table and the even and odd rule agree (32 even, 33 odd, 34 even).
        DT_ENCODING..=DT_HIOS | DT_LOPROC..=DT_HIPROC => {
            if tag % 2 == 0 {
                TagKind::Address
            } else {
                TagKind::Value
            }
        }
        _ => TagKind::Unspecified,
    }
}

/// The name of `tag` without its `DT_` prefix, for 0 to 30 and 32 to 34 (E25). 32 is `PREINIT_ARRAY` (A2). Tag 31 and
/// everything else have no name.
#[must_use]
pub const fn tag_name(tag: i64) -> Option<&'static str> {
    Some(match tag {
        DT_NULL => "NULL",
        DT_NEEDED => "NEEDED",
        DT_PLTRELSZ => "PLTRELSZ",
        DT_PLTGOT => "PLTGOT",
        DT_HASH => "HASH",
        DT_STRTAB => "STRTAB",
        DT_SYMTAB => "SYMTAB",
        DT_RELA => "RELA",
        DT_RELASZ => "RELASZ",
        DT_RELAENT => "RELAENT",
        DT_STRSZ => "STRSZ",
        DT_SYMENT => "SYMENT",
        DT_INIT => "INIT",
        DT_FINI => "FINI",
        DT_SONAME => "SONAME",
        DT_RPATH => "RPATH",
        DT_SYMBOLIC => "SYMBOLIC",
        DT_REL => "REL",
        DT_RELSZ => "RELSZ",
        DT_RELENT => "RELENT",
        DT_PLTREL => "PLTREL",
        DT_DEBUG => "DEBUG",
        DT_TEXTREL => "TEXTREL",
        DT_JMPREL => "JMPREL",
        DT_BIND_NOW => "BIND_NOW",
        DT_INIT_ARRAY => "INIT_ARRAY",
        DT_FINI_ARRAY => "FINI_ARRAY",
        DT_INIT_ARRAYSZ => "INIT_ARRAYSZ",
        DT_FINI_ARRAYSZ => "FINI_ARRAYSZ",
        DT_RUNPATH => "RUNPATH",
        DT_FLAGS => "FLAGS",
        DT_PREINIT_ARRAY => "PREINIT_ARRAY",
        DT_PREINIT_ARRAYSZ => "PREINIT_ARRAYSZ",
        DT_SYMTAB_SHNDX => "SYMTAB_SHNDX",
        _ => return None,
    })
}

/// One dynamic entry, widened to the largest class. `value` is `d_val` or `d_ptr` (the union holds the same bytes);
/// [`DynEntry::kind`] says which the tag means.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DynEntry {
    /// `d_tag`, signed (sign-extended from 32 bits in ELF32).
    pub tag: i64,
    /// `d_un`, zero-extended.
    pub value: u64,
}

impl DynEntry {
    /// The kind of this entry's tag (E25).
    #[must_use]
    pub const fn kind(&self) -> TagKind {
        tag_kind(self.tag)
    }

    /// The name of the tag, without `DT_`.
    #[must_use]
    pub const fn name(&self) -> Option<&'static str> {
        tag_name(self.tag)
    }

    /// `d_val`, when the tag's kind is [`TagKind::Value`].
    #[must_use]
    pub const fn as_value(&self) -> Option<u64> {
        match self.kind() {
            TagKind::Value => Some(self.value),
            _ => None,
        }
    }

    /// `d_ptr` (a virtual address), when the tag's kind is [`TagKind::Address`].
    #[must_use]
    pub const fn as_address(&self) -> Option<u64> {
        match self.kind() {
            TagKind::Address => Some(self.value),
            _ => None,
        }
    }

    /// Whether the tag is 32, the number the gABI table gives to both `DT_ENCODING` and `DT_PREINIT_ARRAY` (A2).
    #[must_use]
    pub const fn is_tag_32_ambiguity(&self) -> bool {
        self.tag == DT_ENCODING
    }
}

/// The value of `DT_FLAGS`: every bit is kept; the five the gABI names are available by name (E25).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DynFlags(pub u64);

impl DynFlags {
    /// All bits, named or not.
    #[must_use]
    pub const fn bits(&self) -> u64 {
        self.0
    }

    /// Whether every bit of `mask` is set.
    #[must_use]
    pub const fn has(&self, mask: u64) -> bool {
        self.0 & mask == mask
    }

    /// The bits the gABI does not name (0x20 and above; the GNU flag bits are not in the corpus).
    #[must_use]
    pub const fn unnamed_bits(&self) -> u64 {
        self.0 & !(DF_ORIGIN | DF_SYMBOLIC | DF_TEXTREL | DF_BIND_NOW | DF_STATIC_TLS)
    }

    /// The names (without `DF_`) of the named bits that are set, in bit order.
    pub fn names(&self) -> impl Iterator<Item = &'static str> + '_ {
        NAMED_DF
            .iter()
            .filter(|(bit, _)| self.0 & bit != 0)
            .map(|&(_, n)| n)
    }
}

/// An address and size pair from the dynamic table, returned as the file gives it: not mapped, not resolved, not
/// applied (E25, E27).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AddrSize {
    /// The virtual address (`d_ptr`).
    pub addr: u64,
    /// The size in bytes from the paired `*SZ` tag, when the table has one.
    pub size: Option<u64>,
    /// The entry size from `DT_RELAENT` or `DT_RELENT`, for those two tables only.
    pub entsize: Option<u64>,
}

/// How the walk of the dynamic array ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DynamicEnd {
    /// A `DT_NULL` entry was found.
    Null,
    /// The bytes ended first (a reported violation, not an error).
    EndOfBytes,
}

/// The dynamic array of one section or segment, read one entry at a time. The walk to the end was done once when the
/// value was built and is bounded by the buffer and `Limits::max_dynamic_entries`.
#[derive(Debug, Clone, Copy)]
pub struct Dynamic<'a> {
    bytes: &'a [u8],
    class: Class,
    data: Data,
    count: u64,
    end: DynamicEnd,
    trailing: u64,
}

impl<'a> Dynamic<'a> {
    pub(crate) fn parse(
        bytes: &'a [u8],
        class: Class,
        data: Data,
        cap: u64,
    ) -> Result<Self, Error> {
        let mut d = Self {
            bytes,
            class,
            data,
            count: 0,
            end: DynamicEnd::EndOfBytes,
            trailing: 0,
        };
        let entsize = d.entry_size();
        loop {
            match d.read(d.count) {
                None => {
                    d.trailing = (bytes.len() as u64) % entsize;
                    return Ok(d);
                }
                Some(e) if e.tag == DT_NULL => {
                    d.end = DynamicEnd::Null;
                    return Ok(d);
                }
                Some(_) if d.count >= cap => {
                    return Err(Error::TooMany {
                        what: "dynamic entries",
                        count: (bytes.len() as u64) / entsize,
                        cap,
                    });
                }
                Some(_) => d.count += 1,
            }
        }
    }

    const fn entry_size(&self) -> u64 {
        match self.class {
            Class::Elf32 => 8,
            Class::Elf64 => 16,
        }
    }

    fn read(&self, index: u64) -> Option<DynEntry> {
        let off = usize::try_from(index.checked_mul(self.entry_size())?).ok()?;
        let r = Rd {
            b: self.bytes,
            data: self.data,
        };
        match self.class {
            Class::Elf32 => {
                let tag = r.u32(off).ok()?;
                let value = r.u32(off.checked_add(4)?).ok()?;
                Some(DynEntry {
                    tag: i64::from(i32::from_ne_bytes(tag.to_ne_bytes())),
                    value: u64::from(value),
                })
            }
            Class::Elf64 => {
                let tag = r.u64(off).ok()?;
                let value = r.u64(off.checked_add(8)?).ok()?;
                Some(DynEntry {
                    tag: i64::from_ne_bytes(tag.to_ne_bytes()),
                    value,
                })
            }
        }
    }

    /// Number of entries before the `DT_NULL` (or before the end of the bytes). The `DT_NULL` is not counted.
    #[must_use]
    pub const fn len(&self) -> u64 {
        self.count
    }

    /// Whether there are no entries before the end.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// How the walk ended.
    #[must_use]
    pub const fn end(&self) -> DynamicEnd {
        self.end
    }

    /// Bytes left over after the last whole entry when the bytes ended without `DT_NULL` (0 otherwise).
    #[must_use]
    pub const fn trailing_bytes(&self) -> u64 {
        self.trailing
    }

    /// Entry `index`, or `None` at or past the end.
    #[must_use]
    pub fn get(&self, index: u64) -> Option<DynEntry> {
        if index >= self.count {
            return None;
        }
        self.read(index)
    }

    /// All entries before the end, in order.
    pub fn iter(&self) -> impl Iterator<Item = DynEntry> + '_ {
        (0..self.count).map_while(|i| self.read(i))
    }

    /// The first entry with `tag`.
    #[must_use]
    pub fn find(&self, tag: i64) -> Option<DynEntry> {
        self.iter().find(|e| e.tag == tag)
    }

    /// The `d_un` of the first entry with `tag`, whatever its kind.
    #[must_use]
    pub fn value_of(&self, tag: i64) -> Option<u64> {
        self.find(tag).map(|e| e.value)
    }

    /// `DT_FLAGS`, every bit kept (E25).
    #[must_use]
    pub fn flags(&self) -> Option<DynFlags> {
        self.value_of(DT_FLAGS).map(DynFlags)
    }

    /// `DT_INIT`: the address of the initialisation function, not resolved.
    #[must_use]
    pub fn init(&self) -> Option<u64> {
        self.value_of(DT_INIT)
    }

    /// `DT_FINI`: the address of the termination function, not resolved.
    #[must_use]
    pub fn fini(&self) -> Option<u64> {
        self.value_of(DT_FINI)
    }

    fn pair(&self, addr_tag: i64, size_tag: i64, ent_tag: Option<i64>) -> Option<AddrSize> {
        Some(AddrSize {
            addr: self.value_of(addr_tag)?,
            size: self.value_of(size_tag),
            entsize: ent_tag.and_then(|t| self.value_of(t)),
        })
    }

    /// `DT_RELA` with `DT_RELASZ` and `DT_RELAENT`.
    #[must_use]
    pub fn rela(&self) -> Option<AddrSize> {
        self.pair(DT_RELA, DT_RELASZ, Some(DT_RELAENT))
    }

    /// `DT_REL` with `DT_RELSZ` and `DT_RELENT`.
    #[must_use]
    pub fn rel(&self) -> Option<AddrSize> {
        self.pair(DT_REL, DT_RELSZ, Some(DT_RELENT))
    }

    /// `DT_JMPREL` with `DT_PLTRELSZ`.
    #[must_use]
    pub fn jmprel(&self) -> Option<AddrSize> {
        self.pair(DT_JMPREL, DT_PLTRELSZ, None)
    }

    /// `DT_INIT_ARRAY` with `DT_INIT_ARRAYSZ` (E27).
    #[must_use]
    pub fn init_array(&self) -> Option<AddrSize> {
        self.pair(DT_INIT_ARRAY, DT_INIT_ARRAYSZ, None)
    }

    /// `DT_FINI_ARRAY` with `DT_FINI_ARRAYSZ` (E27).
    #[must_use]
    pub fn fini_array(&self) -> Option<AddrSize> {
        self.pair(DT_FINI_ARRAY, DT_FINI_ARRAYSZ, None)
    }

    /// `DT_PREINIT_ARRAY` with `DT_PREINIT_ARRAYSZ` (E27).
    #[must_use]
    pub fn preinit_array(&self) -> Option<AddrSize> {
        self.pair(DT_PREINIT_ARRAY, DT_PREINIT_ARRAYSZ, None)
    }
}

impl<'a> Elf<'a> {
    /// The dynamic array: from the first `SHT_DYNAMIC` section, or, when there is none or its bytes (or the section
    /// header table) cannot be read, from the first `PT_DYNAMIC` segment. `Ok(None)` when the file has neither. A
    /// section above the entry cap is an error, not a reason to use the segment.
    ///
    /// # Errors
    ///
    /// [`Error::TooMany`] above `Limits::max_dynamic_entries`; the bytes' [`Error::OutOfBounds`]; or a table error
    /// (section or program header table) when no other source exists.
    pub fn dynamic(&self) -> Result<Option<Dynamic<'a>>, Error> {
        let mut first_err = None;
        match self.section_headers() {
            Ok(shs) => {
                if let Some(sh) = shs.iter().find(|s| s.sh_type == SHT_DYNAMIC) {
                    match self.dynamic_from_section(&sh) {
                        Ok(d) => return Ok(d),
                        Err(e @ Error::TooMany { .. }) => return Err(e),
                        Err(e) => first_err = Some(e),
                    }
                }
            }
            Err(e) => first_err = Some(e),
        }
        match self.program_headers() {
            Ok(phs) => match phs.iter().find(|p| p.p_type == PT_DYNAMIC) {
                Some(ph) => self.dynamic_from_segment(&ph),
                None => first_err.map_or(Ok(None), Err),
            },
            Err(e) => Err(first_err.unwrap_or(e)),
        }
    }

    /// The dynamic array of a `SHT_DYNAMIC` section; `None` for other sections. `sh_entsize` is not consulted: the
    /// entry size is that of the class (E2).
    ///
    /// # Errors
    ///
    /// [`Error::OutOfBounds`] for the bytes, [`Error::TooMany`] above the cap.
    pub fn dynamic_from_section(&self, sh: &SectionHeader) -> Result<Option<Dynamic<'a>>, Error> {
        if sh.sh_type != SHT_DYNAMIC {
            return Ok(None);
        }
        let bytes = self.section_bytes(sh)?;
        self.dynamic_in(bytes).map(Some)
    }

    /// The dynamic array in the file bytes of a `PT_DYNAMIC` segment; `None` for other segments.
    ///
    /// # Errors
    ///
    /// [`Error::OutOfBounds`] for the bytes, [`Error::TooMany`] above the cap.
    pub fn dynamic_from_segment(&self, ph: &ProgramHeader) -> Result<Option<Dynamic<'a>>, Error> {
        if ph.p_type != PT_DYNAMIC {
            return Ok(None);
        }
        let bytes = self.segment_bytes(ph)?;
        self.dynamic_in(bytes).map(Some)
    }

    fn dynamic_in(&self, bytes: &'a [u8]) -> Result<Dynamic<'a>, Error> {
        Dynamic::parse(
            bytes,
            self.header.ident.class,
            self.header.ident.data,
            self.limits.max_dynamic_entries,
        )
    }

    /// The violations of the dynamic array: no `DT_NULL` before the end of the bytes (E25), and bytes after the last
    /// whole entry; or an array above the entry cap, which is not walked. Empty when the file has no dynamic array or
    /// its bytes cannot be located (that is reported by [`Elf::violations`] against the table, section or segment).
    #[must_use]
    pub fn dynamic_violations(&self) -> Vec<Violation> {
        let mut v = Vec::new();
        match self.dynamic() {
            Ok(Some(d)) if d.end() == DynamicEnd::EndOfBytes => {
                v.push(Violation::DynamicNotTerminated);
                if d.trailing_bytes() != 0 {
                    v.push(Violation::DynamicTrailingBytes {
                        extra: d.trailing_bytes(),
                    });
                }
            }
            Err(Error::TooMany {
                what: "dynamic entries",
                cap,
                ..
            }) => v.push(Violation::DynamicAboveCap { cap }),
            _ => {}
        }
        v
    }

    /// The file bytes `addr .. addr + len` of a virtual address range, found through the `PT_LOAD` segments (E25: the
    /// addresses in the dynamic table are virtual). The whole range must lie inside the file-backed part of one
    /// `PT_LOAD` segment (`p_vaddr .. p_vaddr + p_filesz`) and the mapped file range inside the buffer; the first
    /// segment that qualifies is used.
    ///
    /// # Errors
    ///
    /// [`Error::NotMapped`] when no load segment holds the range (or the arithmetic overflows),
    /// [`Error::OutOfBounds`] when the mapped file range leaves the buffer, or the program header table's error.
    pub fn map_vaddr(&self, what: &'static str, addr: u64, len: u64) -> Result<&'a [u8], Error> {
        let not_mapped = || Error::NotMapped { what, addr, len };
        let end = addr.checked_add(len).ok_or_else(not_mapped)?;
        for ph in self.program_headers()?.iter() {
            if ph.p_type != PT_LOAD {
                continue;
            }
            let Some(seg_end) = ph.vaddr.checked_add(ph.filesz) else {
                continue;
            };
            if addr >= ph.vaddr && end <= seg_end {
                let off = ph
                    .offset
                    .checked_add(addr - ph.vaddr)
                    .ok_or_else(not_mapped)?;
                return range(what, self.bytes, off, len);
            }
        }
        Err(not_mapped())
    }

    /// The dynamic string table: `DT_STRSZ` bytes at the address `DT_STRTAB` gives, mapped through the load segments.
    ///
    /// # Errors
    ///
    /// [`Error::MissingTag`] when either tag is absent, and the errors of [`Elf::map_vaddr`].
    pub fn dynamic_strtab(&self, dynamic: &Dynamic<'a>) -> Result<&'a [u8], Error> {
        let addr = dynamic
            .value_of(DT_STRTAB)
            .ok_or(Error::MissingTag { what: "DT_STRTAB" })?;
        let size = dynamic
            .value_of(DT_STRSZ)
            .ok_or(Error::MissingTag { what: "DT_STRSZ" })?;
        self.map_vaddr("dynamic string table", addr, size)
    }

    /// The string at `offset` of the dynamic string table (E25, E17).
    ///
    /// # Errors
    ///
    /// The errors of [`Elf::dynamic_strtab`], then [`Error::BadStringIndex`], [`Error::Unterminated`] or
    /// [`Error::NameTooLong`].
    pub fn dynamic_string(&self, dynamic: &Dynamic<'a>, offset: u64) -> Result<&'a [u8], Error> {
        let table = self.dynamic_strtab(dynamic)?;
        lookup(table, table.len(), offset, self.limits.max_name_len)
    }

    /// The names of every `DT_NEEDED` entry in order. Each item is its own result: a bad entry does not stop the others.
    pub fn needed(
        &self,
        dynamic: &Dynamic<'a>,
    ) -> impl Iterator<Item = Result<&'a [u8], Error>> + use<'a> {
        let table = self.dynamic_strtab(dynamic).map(|t| (t, terminated_len(t)));
        let cap = self.limits.max_name_len;
        let dynamic = *dynamic;
        (0..dynamic.len())
            .filter_map(move |i| dynamic.get(i))
            .filter(|e| e.tag == DT_NEEDED)
            .map(move |e| {
                let (table, end) = table.clone()?;
                lookup(table, end, e.value, cap)
            })
    }

    fn named(&self, dynamic: &Dynamic<'a>, tag: i64) -> Option<Result<&'a [u8], Error>> {
        let e = dynamic.find(tag)?;
        Some(self.dynamic_string(dynamic, e.value))
    }

    /// `DT_SONAME`, when present.
    #[must_use]
    pub fn soname(&self, dynamic: &Dynamic<'a>) -> Option<Result<&'a [u8], Error>> {
        self.named(dynamic, DT_SONAME)
    }

    /// `DT_RPATH`, when present (level 2; `DT_RUNPATH` wins when both exist, E25).
    #[must_use]
    pub fn rpath(&self, dynamic: &Dynamic<'a>) -> Option<Result<&'a [u8], Error>> {
        self.named(dynamic, DT_RPATH)
    }

    /// `DT_RUNPATH`, when present.
    #[must_use]
    pub fn runpath(&self, dynamic: &Dynamic<'a>) -> Option<Result<&'a [u8], Error>> {
        self.named(dynamic, DT_RUNPATH)
    }

    /// The `SysV` hash table in a `SHT_HASH` section; `Ok(None)` for other sections (E26).
    ///
    /// # Errors
    ///
    /// The section bytes' [`Error::OutOfBounds`] and the errors of [`SysvHash::parse`].
    pub fn sysv_hash(&self, sh: &SectionHeader) -> Result<Option<SysvHash<'a>>, Error> {
        if sh.sh_type != SHT_HASH {
            return Ok(None);
        }
        let bytes = self.section_bytes(sh)?;
        SysvHash::parse(bytes, self.header.ident.data).map(Some)
    }

    /// The `SysV` hash table at the address `DT_HASH` gives, mapped through the load segments (the header first, then
    /// the whole table); `Ok(None)` when the table has no `DT_HASH`.
    ///
    /// # Errors
    ///
    /// The errors of [`Elf::map_vaddr`] and [`SysvHash::parse`].
    pub fn sysv_hash_from_dynamic(
        &self,
        dynamic: &Dynamic<'a>,
    ) -> Result<Option<SysvHash<'a>>, Error> {
        let Some(addr) = dynamic.value_of(DT_HASH) else {
            return Ok(None);
        };
        let data = self.header.ident.data;
        let head = self.map_vaddr("hash table header", addr, 8)?;
        let need = SysvHash::parse_header(head, data)?.2;
        let all = self.map_vaddr("hash table", addr, need)?;
        SysvHash::parse(all, data).map(Some)
    }
}

/// `elf_hash` of the gABI (E26, Figure 5-13): a 4-bit shift and a `0xf0000000` fold, over the bytes of `name` up to the
/// first NUL (the C function stops there). The C type is `unsigned long`; the table's words are 32 bits, so this uses
/// 32-bit arithmetic (a decision, see `docs/sources.md` Build notes).
#[must_use]
pub fn elf_hash(name: &[u8]) -> u32 {
    let mut h: u32 = 0;
    for &c in name.iter().take_while(|&&c| c != 0) {
        h = (h << 4).wrapping_add(u32::from(c));
        let g = h & 0xf000_0000;
        if g != 0 {
            h ^= g >> 24;
        }
        h &= !g;
    }
    h
}

/// A `SysV` hash table (E26): `nbucket`, `nchain`, `bucket[nbucket]`, `chain[nchain]`, all 4-byte words in the file's
/// byte order for both classes. Nothing is read until asked, one word at a time, inside the bytes the table was checked
/// against.
#[derive(Debug, Clone, Copy)]
pub struct SysvHash<'a> {
    bytes: &'a [u8],
    data: Data,
    nbucket: u32,
    nchain: u32,
}

impl<'a> SysvHash<'a> {
    /// `(nbucket, nchain, bytes needed)` from the first 8 bytes.
    fn parse_header(bytes: &[u8], data: Data) -> Result<(u32, u32, u64), Error> {
        let r = Rd { b: bytes, data };
        let nbucket = r.u32(0)?;
        let nchain = r.u32(4)?;
        // Both are 32-bit, so this sum cannot overflow u64.
        let need = 8 + 4 * (u64::from(nbucket) + u64::from(nchain));
        Ok((nbucket, nchain, need))
    }

    /// Reads the header and checks that the two arrays lie inside `bytes`.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] when `bytes` is under 8 bytes or shorter than the header says the table is.
    pub fn parse(bytes: &'a [u8], data: Data) -> Result<Self, Error> {
        let (nbucket, nchain, need) = Self::parse_header(bytes, data)?;
        if need > bytes.len() as u64 {
            return Err(Error::Truncated {
                need,
                have: bytes.len() as u64,
            });
        }
        Ok(Self {
            bytes,
            data,
            nbucket,
            nchain,
        })
    }

    /// `nbucket`.
    #[must_use]
    pub const fn nbucket(&self) -> u32 {
        self.nbucket
    }

    /// `nchain`: the number of symbol table entries the table should cover (E26).
    #[must_use]
    pub const fn nchain(&self) -> u32 {
        self.nchain
    }

    fn word(&self, index: u64) -> Option<u32> {
        let off = usize::try_from(index.checked_mul(4)?.checked_add(8)?).ok()?;
        Rd {
            b: self.bytes,
            data: self.data,
        }
        .u32(off)
        .ok()
    }

    /// `bucket[i]`, or `None` at or past `nbucket`.
    #[must_use]
    pub fn bucket(&self, i: u32) -> Option<u32> {
        if i >= self.nbucket {
            return None;
        }
        self.word(u64::from(i))
    }

    /// `chain[i]`, or `None` at or past `nchain`.
    #[must_use]
    pub fn chain(&self, i: u32) -> Option<u32> {
        if i >= self.nchain {
            return None;
        }
        self.word(u64::from(self.nbucket) + u64::from(i))
    }

    /// Looks `name` up: starts at `bucket[elf_hash(name) % nbucket]` and follows `chain` until `is_match` accepts a
    /// symbol index or the chain reaches `STN_UNDEF` (E26). `is_match` is asked, for each candidate index, whether
    /// that symbol has the wanted name (the symbol table is not this type's business). At most `nchain` candidates are
    /// asked, so a looping chain ends; `nbucket` 0 gives `None` without a division. A chain index at or past `nchain`
    /// ends the walk after that candidate.
    pub fn lookup(&self, name: &[u8], mut is_match: impl FnMut(u32) -> bool) -> Option<u32> {
        let slot = elf_hash(name).checked_rem(self.nbucket)?;
        let mut index = self.bucket(slot)?;
        for _ in 0..self.nchain {
            if index == STN_UNDEF {
                return None;
            }
            if is_match(index) {
                return Some(index);
            }
            index = self.chain(index)?;
        }
        None
    }
}
