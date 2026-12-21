//! Program headers (E22). Offsets are the derived ones of `docs/sources.md` E2; fields are widened to `u64`.

use crate::error::Error;
use crate::header::{PHDR32, PHDR64, Table};
use crate::ident::{Class, Data};
use crate::rd::Rd;

/// `PT_NULL`.
pub const PT_NULL: u32 = 0;
/// `PT_LOAD`.
pub const PT_LOAD: u32 = 1;
/// `PT_DYNAMIC`.
pub const PT_DYNAMIC: u32 = 2;
/// `PT_INTERP`.
pub const PT_INTERP: u32 = 3;
/// `PT_NOTE`.
pub const PT_NOTE: u32 = 4;
/// `PT_SHLIB`.
pub const PT_SHLIB: u32 = 5;
/// `PT_PHDR`.
pub const PT_PHDR: u32 = 6;
/// `PT_TLS`.
pub const PT_TLS: u32 = 7;

/// `e_machine` of x86-64 (X1), the only machine for which `PT_GNU_EH_FRAME` is named (X4).
const EM_X86_64: u16 = 62;
/// `e_machine` of `AArch64` (X3).
const EM_AARCH64: u16 = 183;

/// Which range a `p_type` falls in (E22).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SegmentTypeClass {
    /// 0 to 7, named by the gABI.
    Standard,
    /// 0x60000000 to 0x6fffffff.
    OsSpecific,
    /// 0x70000000 to 0x7fffffff.
    ProcessorSpecific,
    /// Everything else: reserved.
    Reserved,
}

/// One program header, widened to the largest class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProgramHeader {
    /// `p_type`.
    pub p_type: u32,
    /// `p_flags`.
    pub flags: u32,
    /// `p_offset`.
    pub offset: u64,
    /// `p_vaddr`.
    pub vaddr: u64,
    /// `p_paddr`.
    pub paddr: u64,
    /// `p_filesz`.
    pub filesz: u64,
    /// `p_memsz`.
    pub memsz: u64,
    /// `p_align`.
    pub align: u64,
}

impl ProgramHeader {
    /// Reads one header from the start of `entry`, which must hold at least the structure.
    fn read(entry: &[u8], class: Class, data: Data) -> Result<Self, Error> {
        let r = Rd { b: entry, data };
        Ok(match class {
            Class::Elf32 => Self {
                p_type: r.u32(0)?,
                offset: u64::from(r.u32(4)?),
                vaddr: u64::from(r.u32(8)?),
                paddr: u64::from(r.u32(12)?),
                filesz: u64::from(r.u32(16)?),
                memsz: u64::from(r.u32(20)?),
                flags: r.u32(24)?,
                align: u64::from(r.u32(28)?),
            },
            Class::Elf64 => Self {
                p_type: r.u32(0)?,
                flags: r.u32(4)?,
                offset: r.u64(8)?,
                vaddr: r.u64(16)?,
                paddr: r.u64(24)?,
                filesz: r.u64(32)?,
                memsz: r.u64(40)?,
                align: r.u64(48)?,
            },
        })
    }

    /// The gABI name of `p_type` for 0 to 7 (E22).
    #[must_use]
    pub const fn type_name(&self) -> Option<&'static str> {
        Some(match self.p_type {
            PT_NULL => "NULL",
            PT_LOAD => "LOAD",
            PT_DYNAMIC => "DYNAMIC",
            PT_INTERP => "INTERP",
            PT_NOTE => "NOTE",
            PT_SHLIB => "SHLIB",
            PT_PHDR => "PHDR",
            PT_TLS => "TLS",
            _ => return None,
        })
    }

    /// The range `p_type` falls in.
    #[must_use]
    pub const fn type_class(&self) -> SegmentTypeClass {
        match self.p_type {
            0..=7 => SegmentTypeClass::Standard,
            0x6000_0000..=0x6fff_ffff => SegmentTypeClass::OsSpecific,
            0x7000_0000..=0x7fff_ffff => SegmentTypeClass::ProcessorSpecific,
            _ => SegmentTypeClass::Reserved,
        }
    }

    /// The name of `p_type` including the processor supplements' names for `machine` (X4): `GNU_EH_FRAME` (and the
    /// same-valued `SUNW_EH_FRAME`) and `SUNW_UNWIND` on x86-64; `AARCH64_ARCHEXT`, `AARCH64_UNWIND` and
    /// `AARCH64_MEMTAG_MTE` on `AArch64`. Other types give [`ProgramHeader::type_name`].
    #[must_use]
    pub const fn type_name_for_machine(&self, machine: u16) -> Option<&'static str> {
        if machine == EM_X86_64 {
            match self.p_type {
                0x6474_e550 => return Some("GNU_EH_FRAME"),
                0x6464_e550 => return Some("SUNW_UNWIND"),
                _ => {}
            }
        } else if machine == EM_AARCH64 {
            match self.p_type {
                0x7000_0000 => return Some("AARCH64_ARCHEXT"),
                0x7000_0001 => return Some("AARCH64_UNWIND"),
                0x7000_0002 => return Some("AARCH64_MEMTAG_MTE"),
                _ => {}
            }
        }
        self.type_name()
    }

    /// `PF_R`, `PF_W`, `PF_X` as booleans (E22); other flag bits stay in `flags`.
    #[must_use]
    pub const fn permissions(&self) -> (bool, bool, bool) {
        (
            self.flags & 4 != 0,
            self.flags & 2 != 0,
            self.flags & 1 != 0,
        )
    }
}

/// The program header table, read lazily one entry at a time.
#[derive(Debug, Clone)]
pub struct ProgramHeaders<'a> {
    bytes: &'a [u8],
    table: Option<Table>,
    class: Class,
    data: Data,
}

impl<'a> ProgramHeaders<'a> {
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

    /// Number of entries (0 when the file has no program header table).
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

    /// Entry `index`, or `None` past the end. The table was checked against the buffer when it was located, so a
    /// located entry always reads.
    #[must_use]
    pub fn get(&self, index: u64) -> Option<ProgramHeader> {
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
            Class::Elf32 => PHDR32,
            Class::Elf64 => PHDR64,
        };
        let entry = self
            .bytes
            .get(start..start.checked_add(usize::from(size))?)?;
        ProgramHeader::read(entry, self.class, self.data).ok()
    }

    /// All entries in table order.
    pub fn iter(&self) -> impl Iterator<Item = ProgramHeader> + '_ {
        (0..self.len()).map_while(|i| self.get(i))
    }
}
