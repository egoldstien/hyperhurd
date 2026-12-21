//! `__ksymtab`, the exported symbols of a `vmlinux`: the `ksymtab.*` rows of `ROADMAP.md`.
//!
//! Two ways in. [`Ksymtab::from_sections`] reads an ELF that still has section headers. [`Ksymtab::search`] is a
//! search over the loaded bytes for a stripped image: runs of entries whose fields resolve to a value inside the
//! loaded image and to a C identifier, with the names in non-decreasing byte order. The longest run over every
//! entry layout wins, with the runs that touch it. A search result is evidence, not a parsed field:
//! [`Ksymtab::method`] says which way was used.
//!
//! The layouts are the facts of `docs/facts-kallsyms.md` section 2, re-read at pinned tags in `docs/sources.md`,
//! "ksymtab re-verified". In short: two or three fields, each a place-relative `s32` (x86 and arm64) or a pointer;
//! a CRC word per entry in `__kcrctab`; `__ksymtab_gpl` beside `__ksymtab` up to v7.0; from v7.1 one table and a
//! flag byte per entry in `__kflagstab`. Nothing here allocates.

use crate::Error;
use crate::Vmlinux;
use crate::bytes::{Endian, u32_e, u64_e};
use crate::sections::{Sections as ElfSections, SymbolTable};

/// The fewest consecutive entries the search accepts as a table.
pub const MIN_RUN: usize = 8;
/// The most entries read from one table.
pub const MAX_EXPORTS: usize = 1 << 20;
/// The longest name or namespace read, terminator included (`KSYM_NAME_LEN`, 512 from v6.1).
const MAX_NAME: usize = 512;
/// The most `PT_LOAD` segments an image may have.
const MAX_LOADS: usize = 16;
/// The most runs remembered for one layout; the shortest is dropped first.
const MAX_RUNS: usize = 32;
/// The most tables reported: `__ksymtab` and `__ksymtab_gpl`, plus room to see that there are more.
const MAX_TABLES: usize = 4;
/// Alignment slack allowed between the tables, the CRCs, the flags and the strings.
const SLACK: usize = 16;
/// The fewest strings a run needs to be reported by [`find_ksym_strings`].
const MIN_STRINGS: usize = 32;
/// The most string blocks a search ties entry names to.
const MAX_BLOCKS: usize = 64;
/// Entries looked at on each side of the tables for ones that resolve but are not part of them.
const STRAY_WINDOW: usize = 64;
/// Units of work (entries tried and string bytes read) allowed per image byte, and a floor for small images.
const BUDGET_PER_BYTE: u64 = 64;
const BUDGET_FLOOR: u64 = 1 << 24;

const EM_386: u16 = 3;
const EM_S390: u16 = 22;
const EM_PPC: u16 = 20;
const EM_PPC64: u16 = 21;
const EM_X86_64: u16 = 62;
const EM_AARCH64: u16 = 183;

/// One loaded range of the image.
#[derive(Debug, Clone, Copy, Default)]
struct Load {
    vaddr: u64,
    offset: usize,
    filesz: usize,
    memsz: u64,
}

/// The bytes of a kernel image and where they are linked.
#[derive(Debug, Clone, Copy)]
pub struct KsymImage<'a> {
    data: &'a [u8],
    loads: [Load; MAX_LOADS],
    count: usize,
    wide: bool,
    endian: Endian,
    machine: Option<u16>,
}

impl<'a> KsymImage<'a> {
    /// The loadable segments of an ELF `vmlinux`; `d` is the image `vm` was read from.
    ///
    /// # Errors
    ///
    /// [`Error::Limit`] for more than 16 `PT_LOAD` segments, [`Error::OutOfRange`] when a segment's bytes are not
    /// inside `d`, [`Error::Missing`] when nothing is loaded.
    pub fn from_vmlinux(d: &'a [u8], vm: &Vmlinux<'_>) -> Result<Self, Error> {
        let mut loads = [Load::default(); MAX_LOADS];
        let mut count = 0;
        for s in vm.load_segments() {
            let slot = loads.get_mut(count).ok_or(Error::Limit)?;
            let offset = usize::try_from(s.offset).map_err(|_| Error::OutOfRange)?;
            let filesz = usize::try_from(s.filesz).map_err(|_| Error::OutOfRange)?;
            if offset.checked_add(filesz).is_none_or(|end| end > d.len()) {
                return Err(Error::OutOfRange);
            }
            *slot = Load {
                vaddr: s.vaddr,
                offset,
                filesz,
                memsz: s.memsz.max(s.filesz),
            };
            count += 1;
        }
        if count == 0 {
            return Err(Error::Missing);
        }
        Ok(Self {
            data: d,
            loads,
            count,
            wide: vm.header().bits == 64,
            endian: vm.header().endian,
            machine: Some(vm.header().machine),
        })
    }

    /// A raw image loaded at `base`, occupying `mem_size` bytes of memory (at least `d.len()`; the arm64 `Image`
    /// header's `image_size`, so that values in `.bss` are accepted). Place-relative tables do not depend on `base`;
    /// absolute ones do. `bits` is 32 or 64; `machine` is an ELF `e_machine` hint.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] when `bits` is neither 32 nor 64.
    pub fn flat(
        d: &'a [u8],
        base: u64,
        mem_size: u64,
        bits: u8,
        endian: Endian,
        machine: Option<u16>,
    ) -> Result<Self, Error> {
        if bits != 32 && bits != 64 {
            return Err(Error::Unsupported);
        }
        let mut loads = [Load::default(); MAX_LOADS];
        loads[0] = Load {
            vaddr: base,
            offset: 0,
            filesz: d.len(),
            memsz: mem_size.max(d.len() as u64),
        };
        Ok(Self {
            data: d,
            loads,
            count: 1,
            wide: bits == 64,
            endian,
            machine,
        })
    }

    fn loads(&self) -> &[Load] {
        &self.loads[..self.count]
    }

    const fn mask(&self) -> u64 {
        if self.wide { u64::MAX } else { u32::MAX as u64 }
    }

    /// The file offset of a loaded address that has bytes in the file.
    fn offset_of(&self, vaddr: u64) -> Option<usize> {
        self.loads().iter().find_map(|l| {
            let at = usize::try_from(vaddr.checked_sub(l.vaddr)?).ok()?;
            (at < l.filesz).then(|| l.offset + at)
        })
    }

    /// The address of a file offset inside a loaded segment.
    fn vaddr_of(&self, offset: usize) -> Option<u64> {
        self.loads().iter().find_map(|l| {
            let at = offset.checked_sub(l.offset)?;
            (at < l.filesz).then(|| l.vaddr.wrapping_add(at as u64) & self.mask())
        })
    }

    /// Whether an address lies in the memory image, `.bss` included.
    fn is_loaded(&self, vaddr: u64) -> bool {
        self.loads()
            .iter()
            .any(|l| vaddr.checked_sub(l.vaddr).is_some_and(|at| at < l.memsz))
    }

    fn word32(&self, offset: usize) -> Option<u32> {
        u32_e(self.data, offset, self.endian).ok()
    }

    fn pointer(&self, offset: usize) -> Option<u64> {
        if self.wide {
            u64_e(self.data, offset, self.endian).ok()
        } else {
            self.word32(offset).map(u64::from)
        }
    }

    /// The NUL-terminated string at `offset`, at most `MAX_NAME - 1` bytes.
    fn c_string(&self, offset: usize) -> Option<&'a [u8]> {
        let rest = self.data.get(offset..)?;
        let head = &rest[..rest.len().min(MAX_NAME)];
        let end = head.iter().position(|&b| b == 0)?;
        Some(&head[..end])
    }

    fn identifier(&self, offset: usize) -> Option<&'a [u8]> {
        // Cheap rejection before the terminator is searched for.
        let first = *self.data.get(offset)?;
        if !(first.is_ascii_alphabetic() || first == b'_') {
            return None;
        }
        let s = self.c_string(offset)?;
        s.iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'$'))
            .then_some(s)
    }

    /// A namespace is printable and may be empty (`EXPORT_SYMBOL_FOR_MODULES` writes `module:a,b`).
    fn namespace(&self, offset: usize) -> Option<&'a [u8]> {
        let s = self.c_string(offset)?;
        s.iter().all(|&b| (0x20..0x7f).contains(&b)).then_some(s)
    }
}

/// A place-relative `s32` as the amount to add, with wrapping, to the address it sits at.
fn sign_extend(word: u32) -> u64 {
    let v = i64::from(i32::from_ne_bytes(word.to_ne_bytes()));
    u64::from_ne_bytes(v.to_ne_bytes())
}

/// The shape of one `struct kernel_symbol`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum EntryLayout {
    /// Value, name and namespace as place-relative `s32` (x86 and arm64, v5.4 on): 12 bytes.
    Prel32Namespace,
    /// Value and name as place-relative `s32` (x86 and arm64, v4.19 to v5.3): 8 bytes.
    Prel32,
    /// Value, name and namespace as pointers (v5.4 on): 24 or 12 bytes.
    AbsoluteNamespace,
    /// Value and name as pointers: 16 or 8 bytes.
    Absolute,
}

impl EntryLayout {
    const ALL: [Self; 4] = [
        Self::Prel32Namespace,
        Self::Prel32,
        Self::AbsoluteNamespace,
        Self::Absolute,
    ];

    const fn fields(self) -> usize {
        match self {
            Self::Prel32Namespace | Self::AbsoluteNamespace => 3,
            Self::Prel32 | Self::Absolute => 2,
        }
    }

    const fn is_relative(self) -> bool {
        matches!(self, Self::Prel32Namespace | Self::Prel32)
    }

    /// The size of one entry in an image of `bits` (32 or 64).
    #[must_use]
    pub const fn size(self, bits: u8) -> usize {
        let field = if !self.is_relative() && bits == 64 {
            8
        } else {
            4
        };
        self.fields() * field
    }

    const fn alignment(self, wide: bool) -> u64 {
        if !self.is_relative() && wide { 8 } else { 4 }
    }

    /// Only x86 and arm64 select `HAVE_ARCH_PREL32_RELOCATIONS`; an image with no machine hint tries all.
    const fn possible_on(self, machine: Option<u16>) -> bool {
        !self.is_relative() || matches!(machine, None | Some(EM_386 | EM_X86_64 | EM_AARCH64))
    }
}

/// A resolved entry.
#[derive(Debug, Clone, Copy)]
struct Raw<'a> {
    value: u64,
    name: &'a [u8],
    name_offset: usize,
    namespace: Option<&'a [u8]>,
    namespace_offset: Option<usize>,
}

/// The work left to a search, so that overlapping segments or long strings cannot make it run for hours.
struct Budget(u64);

impl Budget {
    fn new(len: usize) -> Self {
        Self(BUDGET_FLOOR.saturating_add(BUDGET_PER_BYTE.saturating_mul(len as u64)))
    }

    fn spend(&mut self, n: usize) -> Result<(), Error> {
        self.0 = self.0.checked_sub(n as u64).ok_or(Error::Limit)?;
        Ok(())
    }
}

/// Reads and resolves the entry at file offset `at`, or `None` when any field does not fit the layout.
/// `read` grows by the string bytes looked at.
fn entry<'a>(
    img: &KsymImage<'a>,
    layout: EntryLayout,
    at: usize,
    read: &mut usize,
) -> Option<Raw<'a>> {
    let step = layout.size(if img.wide { 64 } else { 32 }) / layout.fields();
    // (stored word is zero, target address) of field `i`.
    let field = |i: usize| -> Option<(bool, u64)> {
        let off = at.checked_add(i * step)?;
        if layout.is_relative() {
            let raw = img.word32(off)?;
            let delta = sign_extend(raw);
            Some((
                raw == 0,
                img.vaddr_of(off)?.wrapping_add(delta) & img.mask(),
            ))
        } else {
            let p = img.pointer(off)?;
            Some((p == 0, p))
        }
    };
    let (value_zero, value) = field(0)?;
    // The raw s390 kernels read before v7.0 (Alpine 5.10.180 and 6.1.175) hold zero in the value of some entries, of
    // text and data alike (341 of 7895 at 6.1.175; the cause is not read from the kernel source). Such an entry
    // stays one when the name resolves: the names are strictly sorted and lie in one string block, which is the
    // evidence. A place-relative word is never zero.
    if if value_zero {
        layout.is_relative()
    } else {
        !img.is_loaded(value)
    } {
        return None;
    }
    let (name_zero, name_at) = field(1)?;
    if name_zero {
        return None;
    }
    let name_offset = img.offset_of(name_at)?;
    let name = img.identifier(name_offset);
    // A string that is refused may have been searched to the cap.
    *read += name.map_or(MAX_NAME, <[u8]>::len);
    let name = name?;
    let mut namespace = None;
    let mut namespace_offset = None;
    if layout.fields() == 3 {
        let (ns_zero, ns_at) = field(2)?;
        if !ns_zero {
            let off = img.offset_of(ns_at)?;
            let s = img.namespace(off);
            *read += s.map_or(MAX_NAME, <[u8]>::len);
            let s = s?;
            namespace_offset = Some(off);
            namespace = (!s.is_empty()).then_some(s);
        }
    }
    Some(Raw {
        value,
        name,
        name_offset,
        namespace,
        namespace_offset,
    })
}

/// The file offset that field `i` of the entry at `at` points at, whatever its other fields hold.
fn pointed_at(img: &KsymImage<'_>, layout: EntryLayout, at: usize, i: usize) -> Option<usize> {
    let step = layout.size(if img.wide { 64 } else { 32 }) / layout.fields();
    let off = at.checked_add(i * step)?;
    let target = if layout.is_relative() {
        let delta = sign_extend(img.word32(off)?);
        img.vaddr_of(off)?.wrapping_add(delta) & img.mask()
    } else {
        img.pointer(off)?
    };
    img.offset_of(target)
}

/// The string blocks that hold the known names: where the names of real entries are.
struct Blocks {
    block: [(usize, usize); MAX_BLOCKS],
    len: usize,
}

impl Blocks {
    fn find(data: &[u8]) -> Self {
        let mut out = Self {
            block: [(0, 0); MAX_BLOCKS],
            len: 0,
        };
        for (slot, run) in out.block.iter_mut().zip(find_ksym_strings(data)) {
            *slot = (run.offset, run.offset + run.len);
            out.len += 1;
        }
        out
    }

    /// The block that the string at `offset` starts in.
    fn holding(&self, offset: usize) -> Option<usize> {
        self.block[..self.len]
            .iter()
            .position(|&(start, end)| (start..end).contains(&offset))
    }
}

/// One run of entries: `__ksymtab` or `__ksymtab_gpl`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Table {
    /// File offset of the first entry.
    pub offset: usize,
    /// Its address.
    pub vaddr: u64,
    /// The number of entries.
    pub count: usize,
    /// File offset of this table's CRC words, one per entry.
    pub crc: Option<usize>,
    /// File offset of this table's `__kflagstab` bytes, one per entry (v7.1 on).
    pub flags: Option<usize>,
    /// Whether the whole table is `_gpl`; `None` when it is not known from the table.
    pub gpl: Option<bool>,
}

/// How the tables were found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Method {
    /// By section name, or by the `__start_` and `__stop_` symbols.
    Sections,
    /// By searching the loaded bytes; a result of this kind is a hypothesis that passed the checks.
    Search,
}

/// What became of the CRC table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CrcState {
    /// Every table has a CRC word per entry.
    Found,
    /// The layout leaves no room for one (`CONFIG_MODVERSIONS` off).
    Absent,
    /// The bytes after the tables match no known arrangement; no CRC is reported.
    Unrecognised,
}

/// How the words of a CRC array read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CrcForm {
    Literal,
    Relative,
    /// Offsets into the image where the architecture does not use them, or not all of them.
    Unclear,
}

/// The exported symbol tables of an image.
#[derive(Debug, Clone, Copy)]
pub struct Ksymtab<'a> {
    image: KsymImage<'a>,
    layout: EntryLayout,
    tables: [Table; MAX_TABLES],
    count: usize,
    method: Method,
    crc: CrcState,
    relative_crc: bool,
    /// Bytes per CRC slot: 4, or the pointer width where the slot is an `unsigned long` (up to v4.9).
    crc_stride: usize,
    strays: usize,
}

/// One exported symbol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Export<'a> {
    /// The address of the entry itself.
    pub entry: u64,
    /// The exported name.
    pub name: &'a [u8],
    /// The address it names, at its link-time value.
    pub value: u64,
    /// The symbol namespace; `None` for none (a null field or an empty string).
    pub namespace: Option<&'a [u8]>,
    /// The `CONFIG_MODVERSIONS` CRC, when a CRC table was found.
    pub crc: Option<u32>,
    /// Exported with `EXPORT_SYMBOL_GPL`; `None` when the image does not say.
    pub gpl_only: Option<bool>,
}

#[derive(Debug, Clone, Copy, Default)]
struct Run {
    offset: usize,
    count: usize,
    /// The string block the names are in.
    block: usize,
}

/// The longest runs seen for one layout.
struct Runs {
    run: [Run; MAX_RUNS],
    len: usize,
}

impl Runs {
    fn push(&mut self, r: Run) {
        if self.len < MAX_RUNS {
            self.run[self.len] = r;
            self.len += 1;
        } else if let Some(min) = self.run.iter_mut().min_by_key(|x| x.count) {
            if min.count < r.count {
                *min = r;
            }
        }
    }

    fn all(&self) -> &[Run] {
        &self.run[..self.len]
    }
}

/// Entries from `at` that resolve and whose names rise strictly, and the string block of those names. With
/// `blocks`, every name must be in the one block, one that holds the known names.
fn run_length(
    img: &KsymImage<'_>,
    layout: EntryLayout,
    size: usize,
    (at, end): (usize, usize),
    blocks: Option<&Blocks>,
    budget: &mut Budget,
) -> Result<(usize, usize), Error> {
    let mut n = 0;
    // A run begins and ends at an entry with a value: a zero value is accepted between such entries only (see
    // `entry`). At the edge it is not told from what lies beside the table, or from a table read half an entry out
    // of step, so those entries are left to `stray_entries`.
    let mut valued = 0;
    let mut block = 0;
    let mut last: &[u8] = b"";
    let mut off = at;
    while n < MAX_EXPORTS && off.checked_add(size).is_some_and(|e| e <= end) {
        let mut read = 0;
        let found = entry(img, layout, off, &mut read);
        budget.spend(1 + read)?;
        // The linker script sorts the entries by name, the names are unique and the loader relies on it
        // (`bsearch`).
        let Some(e) = found.filter(|e| e.name > last && (n > 0 || e.value != 0)) else {
            break;
        };
        if let Some(blocks) = blocks {
            match blocks.holding(e.name_offset) {
                Some(b) if n == 0 || b == block => block = b,
                _ => break,
            }
        }
        last = e.name;
        n += 1;
        if e.value != 0 {
            valued = n;
        }
        off += size;
    }
    Ok((valued, block))
}

fn scan(
    img: &KsymImage<'_>,
    layout: EntryLayout,
    blocks: &Blocks,
    budget: &mut Budget,
) -> Result<Runs, Error> {
    let size = layout.size(if img.wide { 64 } else { 32 });
    // 4 or 8, so it fits any `usize`.
    let align = if layout.alignment(img.wide) == 8 {
        8
    } else {
        4
    };
    let mut runs = Runs {
        run: [Run::default(); MAX_RUNS],
        len: 0,
    };
    for l in img.loads() {
        let end = l.offset + l.filesz;
        let skew = usize::try_from(l.vaddr % align as u64).unwrap_or(0);
        let mut at = l.offset + (align - skew) % align;
        while at < end {
            let (n, block) = run_length(img, layout, size, (at, end), Some(blocks), budget)?;
            if n >= MIN_RUN {
                runs.push(Run {
                    offset: at,
                    count: n,
                    block,
                });
                // Skip the run, staying on the alignment grid.
                at += (n * size).next_multiple_of(align);
            } else {
                at += align;
            }
        }
    }
    Ok(runs)
}

/// Whether an entry of the chosen tables has `s` as its name. Each table is sorted by name.
fn named(img: &KsymImage<'_>, layout: EntryLayout, chosen: &[Run], s: &[u8]) -> bool {
    let size = layout.size(if img.wide { 64 } else { 32 });
    let at = |r: &Run, i: usize| entry(img, layout, r.offset + i * size, &mut 0);
    chosen.iter().any(|r| {
        let (mut low, mut high) = (0, r.count);
        while low < high {
            let mid = low + (high - low) / 2;
            match at(r, mid).map(|e| e.name.cmp(s)) {
                Some(core::cmp::Ordering::Less) => low = mid + 1,
                Some(core::cmp::Ordering::Greater) => high = mid,
                Some(core::cmp::Ordering::Equal) => return true,
                None => break,
            }
        }
        false
    })
}

/// Entries left out of the chosen tables: those of other runs naming strings of the same block, and, within
/// a short distance before and after the tables, positions whose name field points at the start of a string
/// of the block that no chosen entry names. Export names are unique, so a whole table leaves none.
fn stray_entries(
    img: &KsymImage<'_>,
    layout: EntryLayout,
    blocks: &Blocks,
    runs: &Runs,
    chosen: &[Run],
) -> usize {
    let size = layout.size(if img.wide { 64 } else { 32 });
    let (Some(first), Some(last)) = (chosen.first(), chosen.last()) else {
        return 0;
    };
    let others = || {
        runs.all()
            .iter()
            .filter(|r| r.block == first.block && !chosen.iter().any(|c| c.offset == r.offset))
            // An export's value is a symbol, never a string of the export names: a run of pairs of such strings
            // (a table in `.rodata` of v4.4) is not entries left out.
            .filter(|r| {
                let value =
                    entry(img, layout, r.offset, &mut 0).and_then(|e| img.offset_of(e.value));
                value.and_then(|o| blocks.holding(o)) != Some(first.block)
            })
    };
    let end = last.offset + last.count * size;
    // The strings that positions beside the tables name and no entry does.
    let mut left = [None; 2 * STRAY_WINDOW];
    let beside = (1..=STRAY_WINDOW)
        .filter_map(|k| first.offset.checked_sub(k * size))
        .chain((0..STRAY_WINDOW).filter_map(|k| end.checked_add(k * size)))
        .filter(|&at| !others().any(|r| (r.offset..r.offset + r.count * size).contains(&at)))
        .filter_map(|at| {
            let o = pointed_at(img, layout, at, 1)?;
            let s = img.identifier(o)?;
            (blocks.holding(o) == Some(first.block)
                && o.checked_sub(1).and_then(|p| img.data.get(p)) == Some(&0)
                && !named(img, layout, chosen, s))
            .then_some(o)
        });
    for (slot, o) in left.iter_mut().zip(beside) {
        *slot = Some(o);
    }
    // Nor is a namespace a left-out entry. One pass over the tables, comparing where the strings are: every
    // namespace string is the one some entry points at.
    if layout.fields() == 3 && left.iter().any(Option::is_some) {
        for r in chosen {
            for i in 0..r.count {
                let namespace = pointed_at(img, layout, r.offset + i * size, 2);
                for slot in &mut left {
                    if *slot == namespace {
                        *slot = None;
                    }
                }
            }
        }
    }
    left.iter().flatten().count() + others().map(|r| r.count).sum::<usize>()
}

/// The longest run and the runs that touch it, in address order.
fn chain(runs: &Runs, size: usize) -> ([Run; MAX_TABLES], usize) {
    let mut out = [Run::default(); MAX_TABLES];
    let Some(&best) = runs.all().iter().max_by_key(|r| r.count) else {
        return (out, 0);
    };
    let touches = |a: &Run, b: &Run| {
        let end = a.offset + a.count * size;
        a.block == b.block && b.offset >= end && b.offset - end < size.min(SLACK)
    };
    let mut first = best;
    let mut steps = 0;
    while let Some(&p) = runs.all().iter().find(|p| touches(p, &first)) {
        first = p;
        steps += 1;
        // At most `MAX_TABLES - 1` back, so that `best` is inside the window that is reported.
        if steps >= MAX_TABLES - 1 {
            break;
        }
    }
    out[0] = first;
    let mut len = 1;
    while len < MAX_TABLES {
        let Some(&next) = runs.all().iter().find(|n| touches(&out[len - 1], n)) else {
            break;
        };
        out[len] = next;
        len += 1;
    }
    (out, len)
}

impl<'a> Ksymtab<'a> {
    /// Searches the loaded bytes for the tables. Every layout the machine allows is tried and the longest sorted
    /// run wins, with its neighbours: two touching runs are `__ksymtab` and `__ksymtab_gpl`, in that order. A run
    /// is entries whose names rise strictly and lie in one string block that [`find_ksym_strings`] reports, so an
    /// image without such a block (a kernel without `CONFIG_MODULES`) has no table. The name order is what
    /// separates two tables, so a damaged table whose order breaks with at least [`MIN_RUN`] sorted entries left
    /// reads the same way. A result can be part of the exports only: see [`Ksymtab::stray_entries`].
    ///
    /// # Errors
    ///
    /// [`Error::Missing`] when no run of [`MIN_RUN`] entries exists under any layout, [`Error::Limit`] when the
    /// work budget, proportional to the image size, ran out.
    pub fn search(image: &KsymImage<'a>) -> Result<Self, Error> {
        let blocks = Blocks::find(image.data);
        if blocks.len == 0 {
            return Err(Error::Missing);
        }
        let mut budget = Budget::new(image.data.len());
        let mut best: Option<(EntryLayout, Runs, [Run; MAX_TABLES], usize, usize)> = None;
        for layout in EntryLayout::ALL {
            if !layout.possible_on(image.machine) {
                continue;
            }
            let size = layout.size(if image.wide { 64 } else { 32 });
            let all = scan(image, layout, &blocks, &mut budget)?;
            let (runs, len) = chain(&all, size);
            let total: usize = runs[..len].iter().map(|r| r.count).sum();
            if total > best.as_ref().map_or(0, |b| b.4) {
                best = Some((layout, all, runs, len, total));
            }
        }
        let (layout, all, runs, len, _) = best.ok_or(Error::Missing)?;
        let mut tables = [Table::default(); MAX_TABLES];
        for (i, (t, r)) in tables.iter_mut().zip(&runs[..len]).enumerate() {
            *t = Table {
                offset: r.offset,
                vaddr: image.vaddr_of(r.offset).ok_or(Error::Missing)?,
                count: r.count,
                crc: None,
                flags: None,
                gpl: (len == 2).then_some(i == 1),
            };
        }
        let mut found = Self {
            image: *image,
            layout,
            tables,
            count: len,
            method: Method::Search,
            crc: CrcState::Unrecognised,
            relative_crc: false,
            crc_stride: 4,
            strays: stray_entries(image, layout, &blocks, &all, &runs[..len]),
        };
        found.place_crc_and_flags();
        Ok(found)
    }

    /// How many entries of the same shape lie outside the reported tables but name exported strings. Zero is
    /// what a whole table gives; anything else means the tables are probably only part of the exports (a
    /// damaged entry, or a `_gpl` table shorter than [`MIN_RUN`]). Zero does not prove the reverse: damage to
    /// the very first or last entry's name leaves no trace here. Always zero for [`Method::Sections`].
    #[must_use]
    pub const fn stray_entries(&self) -> usize {
        self.strays
    }

    /// The linker script puts `__ksymtab` (and `_gpl`), `__kcrctab` (and `_gpl`), `__kflagstab` and
    /// `__ksymtab_strings` in that order, so the gap between the last entry and the first string says which of the
    /// CRC and flag arrays are there.
    fn place_crc_and_flags(&mut self) {
        let size = self.entry_size();
        let total: usize = self.tables().iter().map(|t| t.count).sum();
        let Some(last) = self.tables().last() else {
            return;
        };
        let end = last.offset + last.count * size;
        let lowest = self
            .raw_entries()
            .map(|(_, _, e)| {
                e.namespace_offset
                    .map_or(e.name_offset, |n| n.min(e.name_offset))
            })
            .min();
        let Some(gap) = lowest.and_then(|s| s.checked_sub(end)) else {
            return;
        };
        let data = self.image.data;
        let fits = |units: usize| gap >= units * total && gap - units * total < SLACK;
        let usable_flags = |at: usize| {
            data.get(at..at.checked_add(total)?)
                .filter(|f| f.iter().all(|&b| b <= 1))
                .map(|_| at)
        };
        // Missing CRCs are written as zero; a table of mostly zeros or one value is not CRCs.
        let crcs_plausible = |at: usize| match self.crc_form([(at, total)]) {
            CrcForm::Relative => true,
            CrcForm::Unclear => false,
            CrcForm::Literal => {
                let word = |i: usize| self.image.word32(at + 4 * i);
                let nonzero = (0..total)
                    .filter(|&i| word(i).is_some_and(|w| w != 0))
                    .count();
                let varied = (1..total).any(|i| word(i) != word(0));
                nonzero * 2 > total && varied
            }
        };
        // Up to v4.9 a slot is an `unsigned long` holding the CRC as the value of an absolute symbol: eight bytes
        // on a 64-bit kernel, the value zero-extended. No flag array follows one.
        let wide_fits = self.image.wide && gap >= 8 * total && gap - 8 * total < SLACK;
        let wide_plausible = |at: usize| {
            let word = |i: usize| self.image.pointer(at + 8 * i);
            let nonzero = (0..total)
                .filter(|&i| word(i).is_some_and(|w| w != 0))
                .count();
            (0..total).all(|i| word(i).is_some_and(|w| u32::try_from(w).is_ok()))
                && nonzero * 2 > total
                && (1..total).any(|i| word(i) != word(0))
        };
        let wide = wide_fits && !fits(4) && wide_plausible(end);
        let (crc_at, flag_at) = if wide {
            (Some(end), None)
        } else if fits(5) && crcs_plausible(end) && usable_flags(end + 4 * total).is_some() {
            (Some(end), usable_flags(end + 4 * total))
        } else if fits(4) && crcs_plausible(end) {
            (Some(end), None)
        } else if self.count == 1 && fits(1) && usable_flags(end).is_some() {
            (None, usable_flags(end))
        } else if gap < SLACK {
            (None, None)
        } else {
            return;
        };
        self.crc_stride = if wide { 8 } else { 4 };
        self.crc = if crc_at.is_some() {
            CrcState::Found
        } else {
            CrcState::Absent
        };
        self.relative_crc =
            !wide && crc_at.is_some_and(|at| self.crc_form([(at, total)]) == CrcForm::Relative);
        let mut done = 0;
        let count = self.count;
        for t in &mut self.tables[..count] {
            t.crc = crc_at.map(|a| a + self.crc_stride * done);
            t.flags = flag_at.map(|a| a + done);
            done += t.count;
        }
    }

    /// What the words of the CRC arrays `(offset, count)` are. With `CONFIG_MODULE_REL_CRCS` a slot holds the
    /// distance to the word holding the CRC, so every slot points into the image, which literal CRCs do not
    /// do. It is selected up to v5.18 by powerpc (relocatable), s390 (from v5.2) and User-Mode Linux, an x86
    /// image. Slots that mostly point into the image but cannot be read that way are not reported as values.
    fn crc_form(&self, arrays: impl IntoIterator<Item = (usize, usize)>) -> CrcForm {
        let mut total = 0;
        let mut pointing = 0;
        for (at, count) in arrays {
            total += count;
            pointing += (0..count)
                .filter(|i| {
                    let slot = at + 4 * i;
                    self.image.word32(slot) != Some(0) && self.relative_target(slot).is_some()
                })
                .count();
        }
        let selects = matches!(
            self.image.machine,
            None | Some(EM_PPC | EM_PPC64 | EM_S390 | EM_386 | EM_X86_64)
        );
        if total > 0 && pointing == total && selects {
            CrcForm::Relative
        } else if pointing * 2 > total {
            CrcForm::Unclear
        } else {
            CrcForm::Literal
        }
    }

    fn relative_target(&self, slot: usize) -> Option<usize> {
        let delta = sign_extend(self.image.word32(slot)?);
        let target = self.image.vaddr_of(slot)?.wrapping_add(delta) & self.image.mask();
        self.image.offset_of(target)
    }

    /// The tables of an ELF `vmlinux` that has section headers: by the names `__ksymtab`, `__ksymtab_gpl`,
    /// `__kcrctab`, `__kcrctab_gpl` and `__kflagstab`, or by the `__start_` and `__stop_` symbols of those names.
    ///
    /// # Errors
    ///
    /// [`Error::Missing`] when neither names a non-empty table, [`Error::Malformed`] when a table does not hold
    /// whole entries of any layout or its names are not sorted, and the errors of the ELF readers.
    #[allow(clippy::too_many_lines)]
    pub fn from_sections(d: &'a [u8]) -> Result<Self, Error> {
        let vm = Vmlinux::parse(d)?;
        let image = KsymImage::from_vmlinux(d, &vm)?;
        let found = Sections::read(&image)?;
        let tables: [(Option<Span>, Option<Span>, Option<bool>); 2] = [
            (found.ksymtab, found.kcrctab, Some(false)),
            (found.ksymtab_gpl, found.kcrctab_gpl, Some(true)),
        ];
        let two_tables = found.ksymtab_gpl.is_some();
        let mut last_error = Error::Missing;
        let mut budget = Budget::new(d.len());
        'layout: for layout in EntryLayout::ALL {
            if !layout.possible_on(image.machine) {
                continue;
            }
            let size = layout.size(if image.wide { 64 } else { 32 });
            let mut out = Self {
                image,
                layout,
                tables: [Table::default(); MAX_TABLES],
                count: 0,
                method: Method::Sections,
                crc: CrcState::Absent,
                relative_crc: false,
                crc_stride: 4,
                strays: 0,
            };
            for &(span, crc, gpl) in &tables {
                let Some(span) = span else { continue };
                let count = span.size / size;
                let offset = image.offset_of(span.vaddr);
                let Some(offset) = offset.filter(|_| span.size % size == 0) else {
                    last_error = Error::Malformed;
                    continue 'layout;
                };
                // The run stops at `MAX_EXPORTS`, so a longer table is refused here too.
                let range = (offset, offset + span.size);
                if run_length(&image, layout, size, range, None, &mut budget)?.0 != count {
                    last_error = Error::Malformed;
                    continue 'layout;
                }
                let crc = match crc {
                    Some(c) => {
                        // Four bytes a slot, or the pointer width up to v4.9 (see `place_crc_and_flags`).
                        let stride = if image.wide && c.size == 8 * count {
                            8
                        } else {
                            4
                        };
                        // One width for the whole table: a second array of the other width would be read at the
                        // first's stride. (A table is never empty here, as `Sections::read` drops empty spans.)
                        let placed = out.tables().iter().any(|t| t.crc.is_some());
                        if placed && c.size == stride * count && out.crc_stride != stride {
                            last_error = Error::Malformed;
                            continue 'layout;
                        }
                        if !placed {
                            out.crc_stride = stride;
                        }
                        let at = (c.size == stride * count)
                            .then(|| image.offset_of(c.vaddr))
                            .flatten()
                            .filter(|&a| a.checked_add(c.size).is_some_and(|e| e <= d.len()));
                        out.crc = match (at, out.crc) {
                            (Some(_), CrcState::Absent | CrcState::Found) => CrcState::Found,
                            _ => CrcState::Unrecognised,
                        };
                        at
                    }
                    None => None,
                };
                let flags = found
                    .kflagstab
                    .filter(|f| !two_tables && f.size == count)
                    .and_then(|f| image.offset_of(f.vaddr))
                    .filter(|&a| a.checked_add(count).is_some_and(|e| e <= d.len()));
                out.tables[out.count] = Table {
                    offset,
                    vaddr: span.vaddr,
                    count,
                    crc,
                    flags,
                    gpl: two_tables.then_some(gpl == Some(true)),
                };
                out.count += 1;
            }
            if out.count == 0 {
                return Err(Error::Missing);
            }
            let arrays = out.tables().iter().filter_map(|t| Some((t.crc?, t.count)));
            match if out.crc_stride == 8 {
                CrcForm::Literal
            } else {
                out.crc_form(arrays)
            } {
                CrcForm::Literal => {}
                CrcForm::Relative => out.relative_crc = true,
                CrcForm::Unclear => {
                    out.crc = CrcState::Unrecognised;
                    for t in &mut out.tables {
                        t.crc = None;
                    }
                }
            }
            return Ok(out);
        }
        Err(last_error)
    }

    /// The entry layout.
    #[must_use]
    pub const fn layout(&self) -> EntryLayout {
        self.layout
    }

    /// How the tables were found.
    #[must_use]
    pub const fn method(&self) -> Method {
        self.method
    }

    /// Whether a CRC table was found.
    #[must_use]
    pub const fn crc_state(&self) -> CrcState {
        self.crc
    }

    /// The tables in address order.
    #[must_use]
    pub fn tables(&self) -> &[Table] {
        &self.tables[..self.count]
    }

    /// The size of one entry.
    #[must_use]
    pub const fn entry_size(&self) -> usize {
        self.layout.size(if self.image.wide { 64 } else { 32 })
    }

    /// The number of exports in all tables.
    #[must_use]
    pub fn len(&self) -> usize {
        self.tables().iter().map(|t| t.count).sum()
    }

    /// True when there is no export (a value of this type always has one).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The file range covered by the names and namespaces the entries point at.
    #[must_use]
    pub fn strings_range(&self) -> Option<core::ops::Range<usize>> {
        self.raw_entries().fold(None, |acc, (_, _, e)| {
            let mut lo = e.name_offset;
            let mut hi = e.name_offset + e.name.len() + 1;
            if let Some(n) = e.namespace_offset {
                lo = lo.min(n);
                hi = hi.max(n + e.namespace.map_or(0, <[u8]>::len) + 1);
            }
            Some(acc.map_or(lo..hi, |r: core::ops::Range<usize>| {
                r.start.min(lo)..r.end.max(hi)
            }))
        })
    }

    fn raw_entries(&self) -> impl Iterator<Item = (Table, usize, Raw<'a>)> + '_ {
        let size = self.entry_size();
        self.tables().iter().flat_map(move |&t| {
            (0..t.count).filter_map(move |i| {
                entry(&self.image, self.layout, t.offset + i * size, &mut 0).map(|e| (t, i, e))
            })
        })
    }

    /// Every export, table by table in address order.
    pub fn exports(&self) -> impl Iterator<Item = Export<'a>> + '_ {
        let size = self.entry_size();
        self.raw_entries().map(move |(t, i, e)| Export {
            entry: t.vaddr.wrapping_add((i * size) as u64) & self.image.mask(),
            name: e.name,
            value: e.value,
            namespace: e.namespace,
            crc: t.crc.and_then(|at| {
                let slot = at + self.crc_stride * i;
                if self.relative_crc {
                    self.image.word32(self.relative_target(slot)?)
                } else if self.crc_stride == 4 {
                    self.image.word32(slot)
                } else {
                    u32::try_from(self.image.pointer(slot)?).ok()
                }
            }),
            gpl_only: match t.flags {
                // `KSYM_FLAG_GPL_ONLY` is bit 0.
                Some(at) => self.image.data.get(at + i).map(|f| f & 1 != 0),
                None => t.gpl,
            },
        })
    }
}

/// A run of NUL-terminated printable strings that holds the names every kernel exports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StringRun {
    /// File offset of the first string.
    pub offset: usize,
    /// Length in bytes, the last terminator included.
    pub len: usize,
    /// The number of non-empty strings.
    pub strings: usize,
}

/// Candidates for `__ksymtab_strings`; see [`find_ksym_strings`].
#[derive(Debug, Clone)]
pub struct StringRuns<'a> {
    data: &'a [u8],
    pos: usize,
}

/// Looks for runs of at least 32 NUL-terminated printable strings (a single empty string may sit between two)
/// that hold names ending in `printk`, `kfree` and `init_uts_ns`; the linker may merge a name into the tail of a
/// longer one. Candidates, not findings: a BTF string table passes too. [`Ksymtab::strings_range`] is the range
/// the entries point at.
#[must_use]
pub const fn find_ksym_strings(data: &[u8]) -> StringRuns<'_> {
    StringRuns { data, pos: 0 }
}

impl StringRuns<'_> {
    /// The length of the non-empty printable string at `at`, terminator excluded.
    fn string_at(&self, at: usize) -> Option<usize> {
        let rest = self.data.get(at..)?;
        let n = rest
            .iter()
            .take(MAX_NAME)
            .position(|&b| !(0x21..0x7f).contains(&b))?;
        (n > 0 && rest[n] == 0).then_some(n)
    }
}

impl Iterator for StringRuns<'_> {
    type Item = StringRun;

    fn next(&mut self) -> Option<StringRun> {
        while self.pos < self.data.len() {
            let start = self.pos;
            let (mut at, mut end, mut strings, mut probes) = (start, start, 0, 0u8);
            loop {
                if let Some(n) = self.string_at(at) {
                    let s = &self.data[at..at + n];
                    for (bit, probe) in [&b"printk"[..], b"kfree", b"init_uts_ns"]
                        .iter()
                        .enumerate()
                    {
                        if s.ends_with(probe) {
                            probes |= 1 << bit;
                        }
                    }
                    strings += 1;
                    at += n + 1;
                    end = at;
                } else if strings > 0 && at == end && self.data.get(at) == Some(&0) {
                    at += 1;
                } else {
                    break;
                }
            }
            // Past the run, or past the printable bytes that could not start one: none of them does, or the
            // string is too long, and looking again from each would read it once per byte.
            self.pos = if strings > 0 {
                end
            } else {
                let rest = &self.data[start..];
                let printable = rest.iter().position(|&b| !(0x21..0x7f).contains(&b));
                start + printable.map_or(rest.len(), |n| n + 1)
            };
            if strings >= MIN_STRINGS && probes == 0b111 {
                return Some(StringRun {
                    offset: start,
                    len: end - start,
                    strings,
                });
            }
        }
        None
    }
}

/// An address and a size in the image.
#[derive(Debug, Clone, Copy)]
struct Span {
    vaddr: u64,
    size: usize,
}

/// The tables as the section headers or symbols name them.
#[derive(Debug, Default)]
struct Sections {
    ksymtab: Option<Span>,
    ksymtab_gpl: Option<Span>,
    kcrctab: Option<Span>,
    kcrctab_gpl: Option<Span>,
    kflagstab: Option<Span>,
}

const NAMES: [&[u8]; 5] = [
    b"__ksymtab",
    b"__ksymtab_gpl",
    b"__kcrctab",
    b"__kcrctab_gpl",
    b"__kflagstab",
];

impl Sections {
    fn read(img: &KsymImage<'_>) -> Result<Self, Error> {
        let sections = ElfSections::parse(img.data)?;
        let mut spans: [Option<Span>; 5] = [None; 5];
        for (span, name) in spans.iter_mut().zip(NAMES) {
            if let Some((_, s)) = sections.find(name) {
                let size = usize::try_from(s.size).map_err(|_| Error::OutOfRange)?;
                *span = (size != 0).then_some(Span {
                    vaddr: s.addr,
                    size,
                });
            }
        }
        if spans[0].is_none() && spans[1].is_none() {
            if let Some(symbols) = sections.symbols()? {
                spans = Self::from_symbols(&symbols)?;
            }
        }
        let [ksymtab, ksymtab_gpl, kcrctab, kcrctab_gpl, kflagstab] = spans;
        if ksymtab.is_none() && ksymtab_gpl.is_none() {
            return Err(Error::Missing);
        }
        Ok(Self {
            ksymtab,
            ksymtab_gpl,
            kcrctab,
            kcrctab_gpl,
            kflagstab,
        })
    }

    /// The spans between `__start_X` and `__stop_X` (gABI Figure 4-18 symbols).
    fn from_symbols(symbols: &SymbolTable<'_>) -> Result<[Option<Span>; 5], Error> {
        let mut start = [None; 5];
        let mut stop = [None; 5];
        for sym in symbols.iter() {
            let Some(name) = symbols.name_up_to(&sym, MAX_NAME) else {
                continue;
            };
            let (slot, rest) = if let Some(rest) = name.strip_prefix(b"__start_") {
                (&mut start, rest)
            } else if let Some(rest) = name.strip_prefix(b"__stop_") {
                (&mut stop, rest)
            } else {
                continue;
            };
            // `__start___ksymtab` is `__start_` followed by the section name.
            if let Some(n) = NAMES.iter().position(|&x| x == rest) {
                slot[n] = Some(sym.value);
            }
        }
        let mut spans = [None; 5];
        for (span, (a, b)) in spans.iter_mut().zip(start.into_iter().zip(stop)) {
            if let (Some(a), Some(b)) = (a, b) {
                let size = b
                    .checked_sub(a)
                    .and_then(|n| usize::try_from(n).ok())
                    .ok_or(Error::Malformed)?;
                *span = (size != 0).then_some(Span { vaddr: a, size });
            }
        }
        Ok(spans)
    }
}
