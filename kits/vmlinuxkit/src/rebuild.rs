//! A stripped kernel image written back as an ELF file with a symbol table (`rebuild.*`): a model of the file
//! ([`ElfModel`]), built from a recovered [`Kallsyms`] table, and a writer that serialises it into a `Vec<u8>`.
//! Nothing is read from or written to a file.
//!
//! Layouts are the System V gABI's (doc `gabi`, sections `4.eheader`, `4.sheader`, `4.symtab` and `5.pheader`).
//! The symbols come from a search ([`Kallsyms::evidence`] says how good it was), so the output is a
//! reconstruction, not the original `vmlinux`.
//!
//! # `nm` letter to ELF symbol
//!
//! `kallsyms` keeps one `nm` letter per symbol. [`nm_symbol`] turns it into a binding and a type:
//!
//! | Letter | Binding | Type |
//! |---|---|---|
//! | `T`, `t` | global, local | `STT_FUNC` in a code section, else `STT_NOTYPE` |
//! | `W`, `w` | weak | `STT_FUNC` in a code section, else `STT_NOTYPE` |
//! | `V`, `v` | weak | `STT_OBJECT` |
//! | `D d B b R r G g S s` | upper case global, lower case local | `STT_OBJECT` |
//! | `A`, `a` | upper case global, lower case local | `STT_NOTYPE`, always `SHN_ABS` |
//! | anything else | upper case global, otherwise local | `STT_NOTYPE` |
//!
//! # What is lost
//!
//! `kallsyms` does not keep symbol sizes (every `st_size` is 0, the gABI's "unknown"), visibility, file symbols or
//! the original sections. `D`, `R`, `B`, `G` and `S` all become `STT_OBJECT`. The kernel's generator drops some
//! symbols before the table is built (and, without `CONFIG_KALLSYMS_ALL`, every data symbol), and before v6.15
//! it could record a per-CPU symbol as `A`, whatever its letter was. The output's sections are only `.text`,
//! `.init.text`, `.rodata` (not writable), `.data` and `.bss` pieces cut out of the load segments by the `_stext`, `_etext`, `_sinittext`
//! and `_einittext` symbols; the input's own section headers, notes segment and relocations are not carried over.

use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use crate::bytes::u32_e;
use crate::{
    ElfType, Endian, Error, Kallsyms, MAX_NAME, PT_LOAD, SHN_ABS, SHN_LORESERVE, SHT_NOBITS,
    SHT_STRTAB, SHT_SYMTAB, Vmlinux,
};

/// The default cap on the size of a rebuilt file, and on the memory the model's names take.
pub const MAX_REBUILT: usize = 1 << 29;
/// The most load segments a model may hold.
pub const MAX_LOAD_SEGMENTS: usize = 64;
/// The largest `.bss` this module adds to a raw image from its `_end` symbol.
const MAX_RAW_BSS: u64 = 1 << 30;

/// The alignment of load segments in the output: `p_offset` and `p_vaddr` agree modulo this.
const PAGE: u64 = 0x1000;

const SHT_PROGBITS: u32 = 1;
const SHF_WRITE: u64 = 1;
const SHF_ALLOC: u64 = 2;
const SHF_EXECINSTR: u64 = 4;

const STB_LOCAL: u8 = 0;
const STB_GLOBAL: u8 = 1;
const STB_WEAK: u8 = 2;
const STT_NOTYPE: u8 = 0;
const STT_OBJECT: u8 = 1;
const STT_FUNC: u8 = 2;

/// What the caller knows that the image does not say.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RebuildOptions {
    /// `e_machine`. Required for a raw image; for an ELF input it replaces the input's.
    pub machine: Option<u16>,
    /// The ELF class of a raw image, 32 or 64. Default: the pointer width the `kallsyms` search saw, which for a
    /// place-relative table of a raw image is a guess. An ELF input keeps its class.
    pub bits: Option<u8>,
    /// The address of the first byte of a raw image. Default: the base given to [`Kallsyms::find_with_base`];
    /// 0 when the addresses are image offsets; otherwise the address of `_text` or `_stext`, which assumes that the
    /// image starts there. Ignored for an ELF input.
    pub base: Option<u64>,
    /// `e_entry`. Default: the input's for an ELF, the address of `_text` or `_stext` (else the base) for a raw
    /// image.
    pub entry: Option<u64>,
    /// The largest output, in bytes.
    pub max_size: usize,
}

impl Default for RebuildOptions {
    fn default() -> Self {
        Self {
            machine: None,
            bits: None,
            base: None,
            entry: None,
            max_size: MAX_REBUILT,
        }
    }
}

/// Why no ELF file was produced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RebuildError {
    /// The input is an ELF file whose header or program headers cannot be read.
    Image(Error),
    /// A raw image and no `e_machine`.
    NoMachine,
    /// A raw image, no base and no `_text` symbol to take one from.
    NoBase,
    /// The symbol table stopped before the number of symbols it names.
    Incomplete,
    /// A class other than 32 or 64, or an `e_type` of a model that is not executable or shared.
    Class,
    /// An address that does not fit the class, or a range that wraps around.
    AddressRange {
        /// The address.
        address: u64,
    },
    /// No load segment, more than [`MAX_LOAD_SEGMENTS`], or one whose file bytes exceed its memory size.
    Segments,
    /// A symbol or section name longer than [`MAX_NAME`], or with a NUL in it.
    Name,
    /// A section outside the load segments, too many sections, or a symbol naming a section that is not there.
    Section,
    /// The output (or the names on the way to it) would be larger than allowed, or could not be allocated.
    TooLarge {
        /// The cap in force.
        limit: usize,
    },
}

impl fmt::Display for RebuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Image(e) => write!(f, "the input ELF cannot be read: {e}"),
            Self::NoMachine => f.write_str("a raw image needs the machine to be given"),
            Self::NoBase => f.write_str("the address of the raw image is not known"),
            Self::Incomplete => f.write_str("the symbol table ends before its symbol count"),
            Self::Class => f.write_str("the ELF class or type cannot be written"),
            Self::AddressRange { address } => {
                write!(f, "the address {address:#x} does not fit")
            }
            Self::Segments => f.write_str("the load segments cannot be written"),
            Self::Name => f.write_str("a name is too long or holds a NUL"),
            Self::Section => f.write_str("a section or a section reference is out of range"),
            Self::TooLarge { limit } => {
                write!(f, "the output would be larger than {limit} bytes")
            }
        }
    }
}

impl core::error::Error for RebuildError {}

/// A `PT_LOAD` segment of the output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoadSegment<'a> {
    /// `p_vaddr`.
    pub vaddr: u64,
    /// `p_paddr`. A raw image does not say; it is given `p_vaddr`.
    pub paddr: u64,
    /// `p_flags` (4 readable, 2 writable, 1 executable).
    pub flags: u32,
    /// The file bytes of the segment (`p_filesz` of them).
    pub data: &'a [u8],
    /// `p_memsz`.
    pub memsz: u64,
}

/// What a section of the output holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SectionUse {
    /// `SHT_PROGBITS`, allocated and executable.
    Text,
    /// `SHT_PROGBITS`, allocated, writable when its segment is.
    Data,
    /// `SHT_NOBITS`: the memory a segment has beyond its file bytes.
    Bss,
}

/// A section of the output: a range of addresses inside one load segment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelSection {
    /// The section name.
    pub name: String,
    /// What it holds.
    pub usage: SectionUse,
    /// `sh_addr`.
    pub addr: u64,
    /// `sh_size`.
    pub size: u64,
}

/// A symbol of the output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelSymbol {
    /// The name, without the `nm` letter.
    pub name: Vec<u8>,
    /// `st_value`.
    pub value: u64,
    /// `st_size`; 0 for every recovered symbol.
    pub size: u64,
    /// The binding (`STB_*`).
    pub binding: u8,
    /// The type (`STT_*`).
    pub kind: u8,
    /// The index into [`ElfModel::sections`] of the section it is defined in; `None` is `SHN_ABS`.
    pub section: Option<usize>,
}

/// The binding and type (`STB_*`, `STT_*`) of an `nm` letter; `in_code` says whether the symbol lies in a code
/// section. See the table in the module documentation.
#[must_use]
pub const fn nm_symbol(letter: u8, in_code: bool) -> (u8, u8) {
    let binding = if letter.is_ascii_uppercase() {
        STB_GLOBAL
    } else {
        STB_LOCAL
    };
    let function = if in_code { STT_FUNC } else { STT_NOTYPE };
    match letter.to_ascii_uppercase() {
        b'T' => (binding, function),
        b'W' => (STB_WEAK, function),
        b'V' => (STB_WEAK, STT_OBJECT),
        b'D' | b'B' | b'R' | b'G' | b'S' => (binding, STT_OBJECT),
        _ => (binding, STT_NOTYPE),
    }
}

/// A plain model of the ELF file to write. It can be built by hand, or from a recovered table with
/// [`ElfModel::from_kallsyms`], changed, and written with [`ElfModel::write`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElfModel<'a> {
    /// 32 or 64.
    pub bits: u8,
    /// Byte order of the file.
    pub endian: Endian,
    /// `e_type`: [`ElfType::Executable`] or [`ElfType::Dynamic`].
    pub file_type: ElfType,
    /// `e_machine`.
    pub machine: u16,
    /// `e_flags`.
    pub flags: u32,
    /// `e_entry`.
    pub entry: u64,
    /// The `PT_LOAD` segments.
    pub segments: Vec<LoadSegment<'a>>,
    /// The sections, without the null section and the three tables the writer adds.
    pub sections: Vec<ModelSection>,
    /// The symbols, without the reserved entry 0.
    pub symbols: Vec<ModelSymbol>,
}

/// A symbol as decoded: letter, address, name.
type Decoded = (u8, u64, Vec<u8>);

/// Decodes the whole table, bounding what the names take: a hostile token table can expand a record far past the
/// bytes it occupies.
fn decode(k: &Kallsyms<'_>, limit: usize) -> Result<Vec<Decoded>, RebuildError> {
    const PER_SYMBOL: usize = 24;
    let too_large = RebuildError::TooLarge { limit };
    let count = usize::try_from(k.len()).map_err(|_| too_large)?;
    let mut total = count.checked_mul(PER_SYMBOL).ok_or(too_large)?;
    let mut out = Vec::new();
    for s in k.symbols() {
        let name: Vec<u8> = s.name.bytes().take(MAX_NAME + 1).collect();
        if name.len() > MAX_NAME || name.contains(&0) {
            return Err(RebuildError::Name);
        }
        total = total.saturating_add(name.len() + 1);
        if total > limit {
            return Err(too_large);
        }
        let letter = u8::try_from(s.kind).map_err(|_| RebuildError::Name)?;
        out.push((letter, s.address, name));
    }
    if out.len() == count {
        Ok(out)
    } else {
        Err(RebuildError::Incomplete)
    }
}

fn address_of(symbols: &[Decoded], name: &[u8]) -> Option<u64> {
    symbols.iter().find(|s| s.2 == name).map(|s| s.1)
}

/// The address ranges that hold code, each with the section name it gets.
fn code_ranges(symbols: &[Decoded]) -> Vec<(u64, u64, &'static str)> {
    let start = address_of(symbols, b"_stext").or_else(|| address_of(symbols, b"_text"));
    // `_text` can precede `_stext` (the boot head); take the lower of the two.
    let start = match (start, address_of(symbols, b"_text")) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    };
    let mut out = Vec::new();
    for (from, to, name) in [
        (start, address_of(symbols, b"_etext"), ".text"),
        (
            address_of(symbols, b"_sinittext"),
            address_of(symbols, b"_einittext"),
            ".init.text",
        ),
    ] {
        match (from, to) {
            (Some(from), Some(to)) if from < to => out.push((from, to, name)),
            _ => {}
        }
    }
    out.sort_unstable();
    out
}

/// A name for the next section called `base`: the first is `base`, then `base.1`, `base.2`.
fn numbered(sections: &[ModelSection], base: &str) -> String {
    let same = sections
        .iter()
        .filter(|s| {
            s.name.strip_prefix(base).is_some_and(|rest| {
                rest.is_empty()
                    || rest
                        .strip_prefix('.')
                        .is_some_and(|n| n.bytes().all(|b| b.is_ascii_digit()))
            })
        })
        .count();
    let mut name = base.to_string();
    if same != 0 {
        name.push('.');
        name.push_str(&same.to_string());
    }
    name
}

fn end_of(address: u64, len: u64) -> Result<u64, RebuildError> {
    address
        .checked_add(len)
        .ok_or(RebuildError::AddressRange { address })
}

/// Cuts each load segment into code and data sections, and adds a `.bss` for memory past its file bytes.
fn split(
    segments: &[LoadSegment<'_>],
    ranges: &[(u64, u64, &'static str)],
) -> Result<Vec<ModelSection>, RebuildError> {
    let has_text = ranges.iter().any(|r| r.2 == ".text");
    let mut out: Vec<ModelSection> = Vec::new();
    let mut push = |usage, base: &str, addr: u64, end: u64| {
        if addr < end {
            out.push(ModelSection {
                name: numbered(&out, base),
                usage,
                addr,
                size: end - addr,
            });
        }
    };
    for seg in segments {
        let filled = end_of(seg.vaddr, seg.data.len() as u64)?;
        let top = end_of(seg.vaddr, seg.memsz)?;
        // The gABI's names: `.data` is writable, `.rodata` is not (4.sheader, special sections).
        let data = if seg.flags & 2 != 0 {
            ".data"
        } else {
            ".rodata"
        };
        // Without `_etext` there is no telling where the code of an executable segment ends.
        if !has_text && seg.flags & 1 != 0 {
            push(SectionUse::Text, ".text", seg.vaddr, filled);
        } else {
            let mut at = seg.vaddr;
            for &(from, to, name) in ranges {
                let (from, to) = (from.max(at), to.min(filled));
                if from < to {
                    push(SectionUse::Data, data, at, from);
                    push(SectionUse::Text, name, from, to);
                    at = to;
                }
            }
            push(SectionUse::Data, data, at, filled);
        }
        push(SectionUse::Bss, ".bss", filled, top);
    }
    Ok(out)
}

/// The section holding `value`: the one that contains it, else one that ends there (`_end`, `__bss_stop`).
fn section_of(sections: &[ModelSection], value: u64) -> Option<usize> {
    let contains = |s: &ModelSection| value >= s.addr && value - s.addr < s.size;
    let ends = |s: &ModelSection| s.addr.checked_add(s.size) == Some(value);
    sections
        .iter()
        .position(contains)
        .or_else(|| sections.iter().position(ends))
}

/// What the input, ELF or raw, says about the file to write.
struct Frame<'a> {
    bits: u8,
    endian: Endian,
    file_type: ElfType,
    machine: u16,
    flags: u32,
    entry: u64,
    segments: Vec<LoadSegment<'a>>,
}

fn elf_frame<'a>(image: &'a [u8], options: &RebuildOptions) -> Result<Frame<'a>, RebuildError> {
    let elf = Vmlinux::parse(image).map_err(RebuildError::Image)?;
    let header = *elf.header();
    let flags_at = if header.bits == 64 { 48 } else { 36 };
    let flags = u32_e(image, flags_at, header.endian).map_err(RebuildError::Image)?;
    let mut segments = Vec::new();
    for s in elf.load_segments().filter(|s| s.memsz != 0) {
        if segments.len() == MAX_LOAD_SEGMENTS || s.filesz > s.memsz {
            return Err(RebuildError::Segments);
        }
        segments.push(LoadSegment {
            vaddr: s.vaddr,
            paddr: s.paddr,
            flags: s.flags,
            data: s.data(image).map_err(RebuildError::Image)?,
            memsz: s.memsz,
        });
    }
    segments.sort_by_key(|s| s.vaddr);
    Ok(Frame {
        bits: header.bits,
        endian: header.endian,
        file_type: header.file_type,
        machine: options.machine.unwrap_or(header.machine),
        flags,
        entry: options.entry.unwrap_or(header.entry),
        segments,
    })
}

fn raw_frame<'a>(
    k: &Kallsyms<'a>,
    symbols: &[Decoded],
    options: &RebuildOptions,
) -> Result<Frame<'a>, RebuildError> {
    let machine = options.machine.ok_or(RebuildError::NoMachine)?;
    let evidence = k.evidence();
    let text = address_of(symbols, b"_text").or_else(|| address_of(symbols, b"_stext"));
    let base = options
        .base
        .or_else(|| k.image_base())
        .or(text)
        .ok_or(RebuildError::NoBase)?;
    let data = k.image();
    let len = data.len() as u64;
    let top = address_of(symbols, b"_end").or_else(|| address_of(symbols, b"__bss_stop"));
    let memsz = top
        .and_then(|end| end.checked_sub(base))
        .filter(|&size| size > len && size - len <= MAX_RAW_BSS)
        .unwrap_or(len);
    let segments = vec![LoadSegment {
        vaddr: base,
        paddr: base,
        flags: 7,
        data,
        memsz,
    }];
    Ok(Frame {
        bits: options.bits.unwrap_or(evidence.pointer_bytes * 8),
        endian: evidence.endian,
        file_type: ElfType::Executable,
        machine,
        flags: 0,
        entry: options.entry.or(text).unwrap_or(base),
        segments,
    })
}

impl<'a> ElfModel<'a> {
    /// The model of the image `kallsyms` was found in, with its symbols. An ELF input keeps its header facts and
    /// load segments; a raw image becomes one read, write and execute segment at its base.
    ///
    /// # Errors
    ///
    /// [`RebuildError::Image`], [`RebuildError::NoMachine`], [`RebuildError::NoBase`],
    /// [`RebuildError::Segments`], [`RebuildError::AddressRange`], and for the symbols
    /// [`RebuildError::Incomplete`], [`RebuildError::Name`] and [`RebuildError::TooLarge`].
    pub fn from_kallsyms(
        kallsyms: &Kallsyms<'a>,
        options: &RebuildOptions,
    ) -> Result<Self, RebuildError> {
        let image = kallsyms.image();
        let decoded = decode(kallsyms, options.max_size)?;
        let frame = if image.starts_with(b"\x7fELF") {
            elf_frame(image, options)?
        } else {
            raw_frame(kallsyms, &decoded, options)?
        };
        if frame.segments.is_empty() {
            return Err(RebuildError::Segments);
        }
        let sections = split(&frame.segments, &code_ranges(&decoded))?;
        let symbols = decoded
            .into_iter()
            .map(|(letter, value, name)| {
                let section = if letter.eq_ignore_ascii_case(&b'A') {
                    None
                } else {
                    section_of(&sections, value)
                };
                let in_code =
                    section.is_some_and(|i| matches!(sections[i].usage, SectionUse::Text));
                let (binding, kind) = nm_symbol(letter, in_code);
                ModelSymbol {
                    name,
                    value,
                    size: 0,
                    binding,
                    kind,
                    section,
                }
            })
            .collect();
        Ok(Self {
            bits: frame.bits,
            endian: frame.endian,
            file_type: frame.file_type,
            machine: frame.machine,
            flags: frame.flags,
            entry: frame.entry,
            segments: frame.segments,
            sections,
            symbols,
        })
    }

    /// Serialises the model: the ELF header, the program headers, the segments' bytes, `.symtab` (local symbols
    /// first), `.strtab`, `.shstrtab` and the section header table. The size is computed and checked against
    /// `max_size` before anything is allocated.
    ///
    /// # Errors
    ///
    /// [`RebuildError::Class`], [`RebuildError::Segments`], [`RebuildError::AddressRange`],
    /// [`RebuildError::Name`], [`RebuildError::Section`] and [`RebuildError::TooLarge`].
    pub fn write(&self, max_size: usize) -> Result<Vec<u8>, RebuildError> {
        let e_type: u16 = match self.file_type {
            ElfType::Executable => 2,
            ElfType::Dynamic => 3,
            _ => return Err(RebuildError::Class),
        };
        let wide = match self.bits {
            64 => true,
            32 => false,
            _ => return Err(RebuildError::Class),
        };
        let homes = self.check(wide)?;
        let plan = self.plan(wide, max_size)?;
        let mut out = Out {
            bytes: Vec::new(),
            endian: self.endian,
            wide,
        };
        let too_large = RebuildError::TooLarge { limit: max_size };
        out.bytes
            .try_reserve_exact(plan.total)
            .map_err(|_| too_large)?;
        out.bytes.resize(plan.total, 0);
        self.write_headers(&mut out, &plan, e_type);
        for (s, &at) in self.segments.iter().zip(&plan.offsets) {
            out.copy(at, s.data);
        }
        let first_global = self.write_symbols(&mut out, &plan);
        self.write_sections(&mut out, &plan, &homes, first_global);
        Ok(out.bytes)
    }

    /// Checks every value the writer will store and returns the segment each section lies in.
    fn check(&self, wide: bool) -> Result<Vec<usize>, RebuildError> {
        let max = if wide { u64::MAX } else { u64::from(u32::MAX) };
        let fits = |address: u64| {
            if address <= max {
                Ok(())
            } else {
                Err(RebuildError::AddressRange { address })
            }
        };
        let name_ok = |n: &[u8]| {
            if n.len() <= MAX_NAME && !n.contains(&0) {
                Ok(())
            } else {
                Err(RebuildError::Name)
            }
        };
        if self.segments.is_empty() || self.segments.len() > MAX_LOAD_SEGMENTS {
            return Err(RebuildError::Segments);
        }
        fits(self.entry)?;
        for s in &self.segments {
            if s.data.len() as u64 > s.memsz {
                return Err(RebuildError::Segments);
            }
            // The last byte, not one past it: a segment may end at the top of the address space.
            let last = end_of(s.vaddr, s.memsz.saturating_sub(1))?;
            fits(last)?;
            fits(s.paddr)?;
            fits(s.memsz)?;
        }
        // The null section and the three tables are added to these, below the reserved indexes.
        if self.sections.len() >= usize::from(SHN_LORESERVE) - 4 {
            return Err(RebuildError::Section);
        }
        let mut homes = Vec::new();
        for s in &self.sections {
            name_ok(s.name.as_bytes())?;
            fits(s.addr)?;
            fits(s.size)?;
            let home = self
                .segments
                .iter()
                .position(|seg| {
                    let Some(from) = s.addr.checked_sub(seg.vaddr) else {
                        return false;
                    };
                    let limit = match s.usage {
                        SectionUse::Bss => seg.memsz,
                        _ => seg.data.len() as u64,
                    };
                    from.checked_add(s.size).is_some_and(|end| end <= limit)
                })
                .ok_or(RebuildError::Section)?;
            homes.push(home);
        }
        for s in &self.symbols {
            name_ok(&s.name)?;
            fits(s.value)?;
            fits(s.size)?;
            if s.section.is_some_and(|i| i >= self.sections.len()) {
                return Err(RebuildError::Section);
            }
        }
        Ok(homes)
    }

    /// Where everything goes, with the whole size checked against the cap.
    fn plan(&self, wide: bool, max_size: usize) -> Result<Plan, RebuildError> {
        let too_large = RebuildError::TooLarge { limit: max_size };
        // A 32-bit file has 32-bit offsets.
        let cap = if wide {
            max_size as u64
        } else {
            (max_size as u64).min(u64::from(u32::MAX))
        };
        let add = |a: u64, b: u64| a.checked_add(b).filter(|&v| v <= cap).ok_or(too_large);
        let align = |a: u64| add(a, 7).map(|v| v & !7);
        let (ehdr, phdr, shdr, sym): (u64, u64, u64, u64) = if wide {
            (64, 56, 64, 24)
        } else {
            (52, 32, 40, 16)
        };
        let mut at = add(ehdr, phdr * self.segments.len() as u64)?;
        let mut offsets = Vec::new();
        for s in &self.segments {
            let pad = (s.vaddr.wrapping_sub(at)) & (PAGE - 1);
            let offset = add(at, pad)?;
            offsets.push(offset);
            at = add(offset, s.data.len() as u64)?;
        }
        let symtab = align(at)?;
        let symbols = (self.symbols.len() as u64)
            .checked_add(1)
            .and_then(|n| n.checked_mul(sym))
            .ok_or(too_large)?;
        let strtab = add(symtab, symbols)?;
        let mut strtab_len = 1u64;
        for s in self.symbols.iter().filter(|s| !s.name.is_empty()) {
            strtab_len = add(strtab_len, s.name.len() as u64 + 1)?;
        }
        // `st_name` and `sh_name` are 32-bit offsets.
        if strtab_len > u64::from(u32::MAX) {
            return Err(too_large);
        }
        let shstrtab = add(strtab, strtab_len)?;
        let mut shstrtab_len = 1u64;
        for name in self.section_names() {
            shstrtab_len = add(shstrtab_len, name.len() as u64 + 1)?;
        }
        let shoff = align(add(shstrtab, shstrtab_len)?)?;
        let shnum = self.sections.len() as u64 + 4;
        let total = add(shoff, shnum * shdr)?;
        let to = |v: u64| usize::try_from(v).map_err(|_| too_large);
        Ok(Plan {
            offsets: offsets.into_iter().map(to).collect::<Result<_, _>>()?,
            symtab: to(symtab)?,
            strtab: to(strtab)?,
            strtab_len: to(strtab_len)?,
            shstrtab: to(shstrtab)?,
            shstrtab_len: to(shstrtab_len)?,
            shoff: to(shoff)?,
            total: to(total)?,
        })
    }

    /// The names of sections 1 onwards, in header order.
    fn section_names(&self) -> impl Iterator<Item = &[u8]> {
        self.sections.iter().map(|s| s.name.as_bytes()).chain([
            &b".symtab"[..],
            b".strtab",
            b".shstrtab",
        ])
    }

    fn write_headers(&self, out: &mut Out, plan: &Plan, e_type: u16) {
        let wide = out.wide;
        let (ehsize, phentsize, shentsize) = if wide { (64, 56, 64) } else { (52, 32, 40) };
        let class = if wide { 2 } else { 1 };
        let data = match self.endian {
            Endian::Little => 1,
            Endian::Big => 2,
        };
        out.copy(0, &[0x7f, b'E', b'L', b'F', class, data, 1]);
        let shnum = self.sections.len() as u64 + 4;
        let mut at = 16;
        out.put(&mut at, 2, e_type.into());
        out.put(&mut at, 2, self.machine.into());
        out.put(&mut at, 4, 1);
        out.address(&mut at, self.entry);
        out.address(&mut at, ehsize);
        out.address(&mut at, plan.shoff as u64);
        out.put(&mut at, 4, self.flags.into());
        for half in [
            ehsize,
            phentsize,
            self.segments.len() as u64,
            shentsize,
            shnum,
            shnum - 1,
        ] {
            out.put(&mut at, 2, half);
        }

        // Loadable entries appear in ascending `p_vaddr` order (gABI 5.pheader).
        let mut order: Vec<usize> = (0..self.segments.len()).collect();
        order.sort_by_key(|&i| self.segments[i].vaddr);
        for i in order {
            let s = &self.segments[i];
            let (offset, filesz) = (plan.offsets[i] as u64, s.data.len() as u64);
            out.put(&mut at, 4, PT_LOAD.into());
            if wide {
                out.put(&mut at, 4, s.flags.into());
            }
            for v in [offset, s.vaddr, s.paddr, filesz, s.memsz] {
                out.address(&mut at, v);
            }
            if !wide {
                out.put(&mut at, 4, s.flags.into());
            }
            out.address(&mut at, PAGE);
        }
    }

    /// Writes `.symtab` and `.strtab` and returns the index of the first symbol that is not local.
    fn write_symbols(&self, out: &mut Out, plan: &Plan) -> u64 {
        let wide = out.wide;
        let size = if wide { 24 } else { 16 };
        let mut at = plan.symtab + size;
        let mut name_at = 1;
        let mut index = 1;
        let mut first_global = 1;
        for local in [true, false] {
            for s in self
                .symbols
                .iter()
                .filter(|s| (s.binding == STB_LOCAL) == local)
            {
                let name = if s.name.is_empty() {
                    0
                } else {
                    out.copy(plan.strtab + name_at, &s.name);
                    let n = name_at as u64;
                    name_at += s.name.len() + 1;
                    n
                };
                let info = u64::from((s.binding << 4) | (s.kind & 0xf));
                let shndx = s.section.map_or(u64::from(SHN_ABS), |i| i as u64 + 1);
                out.put(&mut at, 4, name);
                if wide {
                    out.put(&mut at, 1, info);
                    out.put(&mut at, 1, 0);
                    out.put(&mut at, 2, shndx);
                    out.put(&mut at, 8, s.value);
                    out.put(&mut at, 8, s.size);
                } else {
                    out.put(&mut at, 4, s.value);
                    out.put(&mut at, 4, s.size);
                    out.put(&mut at, 1, info);
                    out.put(&mut at, 1, 0);
                    out.put(&mut at, 2, shndx);
                }
                index += 1;
            }
            if local {
                first_global = index;
            }
        }
        first_global
    }

    /// Writes `.shstrtab` and the section header table.
    fn write_sections(&self, out: &mut Out, plan: &Plan, homes: &[usize], first_global: u64) {
        let wide = out.wide;
        let shentsize = if wide { 64 } else { 40 };
        let mut names = Vec::new();
        let mut name_at = 1;
        for name in self.section_names() {
            out.copy(plan.shstrtab + name_at, name);
            names.push(name_at as u64);
            name_at += name.len() + 1;
        }
        // Entry 0 is all zero.
        let mut at = plan.shoff + shentsize;
        let count = self.sections.len();
        let mut names = names.into_iter();
        for (s, &home) in self.sections.iter().zip(homes) {
            let seg = &self.segments[home];
            let offset = plan.offsets[home] as u64 + (s.addr - seg.vaddr);
            let (kind, flags) = match s.usage {
                SectionUse::Text => (SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR),
                SectionUse::Data => (
                    SHT_PROGBITS,
                    SHF_ALLOC | if seg.flags & 2 != 0 { SHF_WRITE } else { 0 },
                ),
                SectionUse::Bss => (SHT_NOBITS, SHF_ALLOC | SHF_WRITE),
            };
            out.section(
                &mut at,
                Header {
                    name: names.next().unwrap_or(0),
                    kind,
                    flags,
                    addr: s.addr,
                    offset,
                    size: s.size,
                    link: 0,
                    info: 0,
                    align: 1,
                    entsize: 0,
                },
            );
        }
        let sym = if wide { 24 } else { 16 };
        let table = |name, kind, offset: usize, size: u64| Header {
            name,
            kind,
            flags: 0,
            addr: 0,
            offset: offset as u64,
            size,
            link: 0,
            info: 0,
            align: 1,
            entsize: 0,
        };
        let symtab_len = (self.symbols.len() as u64 + 1) * sym;
        out.section(
            &mut at,
            Header {
                // The string table is the section after this one.
                link: count as u64 + 2,
                info: first_global,
                align: 8,
                entsize: sym,
                ..table(
                    names.next().unwrap_or(0),
                    SHT_SYMTAB,
                    plan.symtab,
                    symtab_len,
                )
            },
        );
        for (offset, size) in [
            (plan.strtab, plan.strtab_len),
            (plan.shstrtab, plan.shstrtab_len),
        ] {
            let header = table(names.next().unwrap_or(0), SHT_STRTAB, offset, size as u64);
            out.section(&mut at, header);
        }
    }
}

/// Recovers nothing new: builds the model from `kallsyms` and writes it, within `options.max_size`.
///
/// # Errors
///
/// As [`ElfModel::from_kallsyms`] and [`ElfModel::write`].
pub fn rebuild_elf(
    kallsyms: &Kallsyms<'_>,
    options: &RebuildOptions,
) -> Result<Vec<u8>, RebuildError> {
    ElfModel::from_kallsyms(kallsyms, options)?.write(options.max_size)
}

/// File offsets of the parts of the output.
struct Plan {
    offsets: Vec<usize>,
    symtab: usize,
    strtab: usize,
    strtab_len: usize,
    shstrtab: usize,
    shstrtab_len: usize,
    shoff: usize,
    total: usize,
}

/// The fields of a section header.
#[derive(Clone, Copy)]
struct Header {
    name: u64,
    kind: u32,
    flags: u64,
    addr: u64,
    offset: u64,
    size: u64,
    link: u64,
    info: u64,
    align: u64,
    entsize: u64,
}

/// The output buffer. It is allocated at its full size first; every offset written comes from the [`Plan`].
struct Out {
    bytes: Vec<u8>,
    endian: Endian,
    wide: bool,
}

impl Out {
    fn copy(&mut self, at: usize, data: &[u8]) {
        self.bytes[at..at + data.len()].copy_from_slice(data);
    }

    /// Stores the low `width` bytes of `v` at `at` and moves past them.
    fn put(&mut self, at: &mut usize, width: usize, v: u64) {
        match self.endian {
            Endian::Little => self.copy(*at, &v.to_le_bytes()[..width]),
            Endian::Big => self.copy(*at, &v.to_be_bytes()[8 - width..]),
        }
        *at += width;
    }

    /// A field that is as wide as the class.
    fn address(&mut self, at: &mut usize, v: u64) {
        let width = if self.wide { 8 } else { 4 };
        self.put(at, width, v);
    }

    fn section(&mut self, at: &mut usize, h: Header) {
        self.put(at, 4, h.name);
        self.put(at, 4, h.kind.into());
        for v in [h.flags, h.addr, h.offset, h.size] {
            self.address(at, v);
        }
        self.put(at, 4, h.link);
        self.put(at, 4, h.info);
        self.address(at, h.align);
        self.address(at, h.entsize);
    }
}
