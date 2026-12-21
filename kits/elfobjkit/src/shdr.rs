//! Section headers (E9 to E15). Offsets are the derived ones of `docs/sources.md` E2; fields are widened to `u64`.

use crate::error::Error;
use crate::header::{SHDR32, SHDR64, Table};
use crate::ident::{Class, Data};
use crate::rd::Rd;

/// `SHT_NULL`.
pub const SHT_NULL: u32 = 0;
/// `SHT_PROGBITS`.
pub const SHT_PROGBITS: u32 = 1;
/// `SHT_SYMTAB`.
pub const SHT_SYMTAB: u32 = 2;
/// `SHT_STRTAB`.
pub const SHT_STRTAB: u32 = 3;
/// `SHT_RELA`.
pub const SHT_RELA: u32 = 4;
/// `SHT_HASH`.
pub const SHT_HASH: u32 = 5;
/// `SHT_DYNAMIC`.
pub const SHT_DYNAMIC: u32 = 6;
/// `SHT_NOTE`.
pub const SHT_NOTE: u32 = 7;
/// `SHT_NOBITS`.
pub const SHT_NOBITS: u32 = 8;
/// `SHT_REL`.
pub const SHT_REL: u32 = 9;
/// `SHT_SHLIB`.
pub const SHT_SHLIB: u32 = 10;
/// `SHT_DYNSYM`.
pub const SHT_DYNSYM: u32 = 11;
/// `SHT_INIT_ARRAY`.
pub const SHT_INIT_ARRAY: u32 = 14;
/// `SHT_FINI_ARRAY`.
pub const SHT_FINI_ARRAY: u32 = 15;
/// `SHT_PREINIT_ARRAY`.
pub const SHT_PREINIT_ARRAY: u32 = 16;
/// `SHT_GROUP`.
pub const SHT_GROUP: u32 = 17;
/// `SHT_SYMTAB_SHNDX`.
pub const SHT_SYMTAB_SHNDX: u32 = 18;

/// `SHF_WRITE`.
pub const SHF_WRITE: u64 = 0x1;
/// `SHF_ALLOC`.
pub const SHF_ALLOC: u64 = 0x2;
/// `SHF_EXECINSTR`.
pub const SHF_EXECINSTR: u64 = 0x4;
/// `SHF_MERGE`.
pub const SHF_MERGE: u64 = 0x10;
/// `SHF_STRINGS`.
pub const SHF_STRINGS: u64 = 0x20;
/// `SHF_INFO_LINK`.
pub const SHF_INFO_LINK: u64 = 0x40;
/// `SHF_LINK_ORDER`.
pub const SHF_LINK_ORDER: u64 = 0x80;
/// `SHF_OS_NONCONFORMING`.
pub const SHF_OS_NONCONFORMING: u64 = 0x100;
/// `SHF_GROUP`.
pub const SHF_GROUP: u64 = 0x200;
/// `SHF_TLS`.
pub const SHF_TLS: u64 = 0x400;
/// `SHF_COMPRESSED`.
pub const SHF_COMPRESSED: u64 = 0x800;
/// `SHF_MASKOS`.
pub const SHF_MASKOS: u64 = 0x0ff0_0000;
/// `SHF_MASKPROC`.
pub const SHF_MASKPROC: u64 = 0xf000_0000;

/// Every flag bit the gABI names individually (E11).
const NAMED_FLAGS: u64 = SHF_WRITE
    | SHF_ALLOC
    | SHF_EXECINSTR
    | SHF_MERGE
    | SHF_STRINGS
    | SHF_INFO_LINK
    | SHF_LINK_ORDER
    | SHF_OS_NONCONFORMING
    | SHF_GROUP
    | SHF_TLS
    | SHF_COMPRESSED;

/// Which range an `sh_type` falls in (E10).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SectionTypeClass {
    /// 0 to 11 and 14 to 18, named by the gABI.
    Standard,
    /// 0x60000000 to 0x6fffffff.
    OsSpecific,
    /// 0x70000000 to 0x7fffffff.
    ProcessorSpecific,
    /// 0x80000000 to 0xffffffff.
    User,
    /// Everything else, including 12 and 13 (not in the gABI table).
    Reserved,
}

/// One section header, widened to the largest class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SectionHeader {
    /// `sh_name`: index into the section-name string table.
    pub name: u32,
    /// `sh_type`.
    pub sh_type: u32,
    /// `sh_flags`: every bit is kept.
    pub flags: u64,
    /// `sh_addr`.
    pub addr: u64,
    /// `sh_offset`.
    pub offset: u64,
    /// `sh_size`.
    pub size: u64,
    /// `sh_link`.
    pub link: u32,
    /// `sh_info`.
    pub info: u32,
    /// `sh_addralign`.
    pub addralign: u64,
    /// `sh_entsize`.
    pub entsize: u64,
}

impl SectionHeader {
    /// Reads one header from the start of `entry`, which must hold at least the structure.
    fn read(entry: &[u8], class: Class, data: Data) -> Result<Self, Error> {
        let r = Rd { b: entry, data };
        Ok(match class {
            Class::Elf32 => Self {
                name: r.u32(0)?,
                sh_type: r.u32(4)?,
                flags: u64::from(r.u32(8)?),
                addr: u64::from(r.u32(12)?),
                offset: u64::from(r.u32(16)?),
                size: u64::from(r.u32(20)?),
                link: r.u32(24)?,
                info: r.u32(28)?,
                addralign: u64::from(r.u32(32)?),
                entsize: u64::from(r.u32(36)?),
            },
            Class::Elf64 => Self {
                name: r.u32(0)?,
                sh_type: r.u32(4)?,
                flags: r.u64(8)?,
                addr: r.u64(16)?,
                offset: r.u64(24)?,
                size: r.u64(32)?,
                link: r.u32(40)?,
                info: r.u32(44)?,
                addralign: r.u64(48)?,
                entsize: r.u64(56)?,
            },
        })
    }

    /// The gABI name of `sh_type` for 0 to 11 and 14 to 18 (E10); 12 and 13 have none.
    #[must_use]
    pub const fn type_name(&self) -> Option<&'static str> {
        Some(match self.sh_type {
            SHT_NULL => "NULL",
            SHT_PROGBITS => "PROGBITS",
            SHT_SYMTAB => "SYMTAB",
            SHT_STRTAB => "STRTAB",
            SHT_RELA => "RELA",
            SHT_HASH => "HASH",
            SHT_DYNAMIC => "DYNAMIC",
            SHT_NOTE => "NOTE",
            SHT_NOBITS => "NOBITS",
            SHT_REL => "REL",
            SHT_SHLIB => "SHLIB",
            SHT_DYNSYM => "DYNSYM",
            SHT_INIT_ARRAY => "INIT_ARRAY",
            SHT_FINI_ARRAY => "FINI_ARRAY",
            SHT_PREINIT_ARRAY => "PREINIT_ARRAY",
            SHT_GROUP => "GROUP",
            SHT_SYMTAB_SHNDX => "SYMTAB_SHNDX",
            _ => return None,
        })
    }

    /// The range `sh_type` falls in.
    #[must_use]
    pub const fn type_class(&self) -> SectionTypeClass {
        match self.sh_type {
            0..=11 | 14..=18 => SectionTypeClass::Standard,
            0x6000_0000..=0x6fff_ffff => SectionTypeClass::OsSpecific,
            0x7000_0000..=0x7fff_ffff => SectionTypeClass::ProcessorSpecific,
            0x8000_0000..=0xffff_ffff => SectionTypeClass::User,
            _ => SectionTypeClass::Reserved,
        }
    }

    /// Whether every given flag bit is set.
    #[must_use]
    pub const fn has_flags(&self, flags: u64) -> bool {
        self.flags & flags == flags
    }

    /// Flag bits the gABI does not name individually, including the OS and processor mask bits (E11).
    #[must_use]
    pub const fn unnamed_flag_bits(&self) -> u64 {
        self.flags & !NAMED_FLAGS
    }

    /// The bits inside `SHF_MASKOS`.
    #[must_use]
    pub const fn os_flag_bits(&self) -> u64 {
        self.flags & SHF_MASKOS
    }

    /// The bits inside `SHF_MASKPROC`.
    #[must_use]
    pub const fn proc_flag_bits(&self) -> u64 {
        self.flags & SHF_MASKPROC
    }

    /// Whether `sh_link` is a section header index: by type (E13), or for any section with `SHF_LINK_ORDER` (E11).
    #[must_use]
    pub const fn link_is_section(&self) -> bool {
        matches!(
            self.sh_type,
            SHT_DYNAMIC
                | SHT_HASH
                | SHT_REL
                | SHT_RELA
                | SHT_SYMTAB
                | SHT_DYNSYM
                | SHT_GROUP
                | SHT_SYMTAB_SHNDX
        ) || self.flags & SHF_LINK_ORDER != 0
    }

    /// Whether `sh_info` is a section header index: for `SHT_REL`, `SHT_RELA`, or any section with `SHF_INFO_LINK`
    /// (E13, E11).
    #[must_use]
    pub const fn info_is_section(&self) -> bool {
        matches!(self.sh_type, SHT_REL | SHT_RELA) || self.flags & SHF_INFO_LINK != 0
    }

    /// Whether the section takes no bytes in the file (`SHT_NOBITS`), or is the inactive `SHT_NULL`.
    #[must_use]
    pub const fn has_no_file_bytes(&self) -> bool {
        self.sh_type == SHT_NOBITS || self.sh_type == SHT_NULL
    }
}

/// The section header table, read lazily one entry at a time.
#[derive(Debug, Clone)]
pub struct SectionHeaders<'a> {
    bytes: &'a [u8],
    table: Option<Table>,
    class: Class,
    data: Data,
}

impl<'a> SectionHeaders<'a> {
    pub(crate) const fn new(
        bytes: &'a [u8],
        table: Option<Table>,
        class: Class,
        data: Data,
    ) -> Self {
        Self {
            bytes,
            table,
            class,
            data,
        }
    }

    /// Number of entries (0 when the file has no section header table).
    #[must_use]
    pub const fn len(&self) -> u64 {
        match &self.table {
            Some(t) => t.count,
            None => 0,
        }
    }

    /// Whether the table has no entries.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Entry `index`, or `None` past the end. Index 0 is the reserved null entry (E12). The table was checked against
    /// the buffer when it was located, so a located entry always reads.
    #[must_use]
    pub fn get(&self, index: u64) -> Option<SectionHeader> {
        let t = self.table.as_ref()?;
        if index >= t.count {
            return None;
        }
        let start = t
            .offset
            .checked_add(index.checked_mul(u64::from(t.entsize))?)?;
        let start = usize::try_from(start).ok()?;
        // Only the structure is read: a larger entry size's padding may be absent after the last one.
        let size = match self.class {
            Class::Elf32 => SHDR32,
            Class::Elf64 => SHDR64,
        };
        let entry = self
            .bytes
            .get(start..start.checked_add(usize::from(size))?)?;
        SectionHeader::read(entry, self.class, self.data).ok()
    }

    /// All entries in table order.
    pub fn iter(&self) -> impl Iterator<Item = SectionHeader> + '_ {
        (0..self.len()).map_while(|i| self.get(i))
    }
}
