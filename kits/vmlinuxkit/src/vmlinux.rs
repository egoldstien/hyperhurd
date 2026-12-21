//! An uncompressed `vmlinux` as an ELF file: the program headers (`vmlinux.elf`) and the notes in its
//! `PT_NOTE` segments (`vmlinux.notes`), read with a small in-crate reader so this crate keeps no dependency.
//!
//! Layouts are the System V gABI's (`D:\reference\elf`, doc `gabi`, sections `4.eheader`, `5.pheader` and
//! `5.pheader.note-section`); the note names and types the kernel writes are re-verified in `docs/sources.md`,
//! "Banner and ELF notes re-verified". Nothing here allocates: every list is an iterator over the image.

use crate::Error;
use crate::bytes::{Endian, slice, u16_e, u32_e, u64_e};
use crate::elf::ElfHeader;

/// `p_type` of a loadable segment (gABI, Figure 5-2).
pub const PT_LOAD: u32 = 1;
/// `p_type` of a note segment (gABI, Figure 5-2).
pub const PT_NOTE: u32 = 4;

/// `p_flags` bit for an executable segment.
const PF_X: u32 = 1;

/// The most notes [`Vmlinux::notes`] yields, errors included. A kernel writes a few dozen.
pub const MAX_NOTES: usize = 1024;
/// The longest note name, without its NUL, that is returned.
pub const MAX_NOTE_NAME: usize = 255;
/// The most `PT_NOTE` segments with bytes of their own that are read.
pub const MAX_NOTE_SEGMENTS: usize = 16;

const PHDR32: usize = 32;
const PHDR64: usize = 56;
/// An ELF note header: `namesz`, `descsz` and `type`, three 4-byte words in both classes (`include/uapi/linux/elf.h`).
const NOTE_HEADER: usize = 12;

/// One program header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Segment {
    /// `p_type`.
    pub kind: u32,
    /// `p_flags` (4 readable, 2 writable, 1 executable).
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

impl Segment {
    /// True for `PT_LOAD`.
    #[must_use]
    pub const fn is_load(&self) -> bool {
        self.kind == PT_LOAD
    }

    /// The bytes of the segment in the file (`p_offset`, `p_filesz`).
    ///
    /// # Errors
    ///
    /// [`Error::OutOfRange`] when the range does not lie inside `d`.
    pub fn data<'d>(&self, d: &'d [u8]) -> Result<&'d [u8], Error> {
        let off = usize::try_from(self.offset).map_err(|_| Error::OutOfRange)?;
        let len = usize::try_from(self.filesz).map_err(|_| Error::OutOfRange)?;
        slice(d, off, len).map_err(|_| Error::OutOfRange)
    }
}

/// Where the kernel is linked: the virtual and physical address of its lowest loadable segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkBase {
    /// `p_vaddr` of the lowest `PT_LOAD` segment that occupies memory.
    pub vaddr: u64,
    /// `p_paddr` of the same segment.
    pub paddr: u64,
}

/// The program headers of an ELF `vmlinux`, validated to lie inside the image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Vmlinux<'a> {
    data: &'a [u8],
    header: ElfHeader,
    table: usize,
    entry_size: usize,
    count: u16,
}

impl<'a> Vmlinux<'a> {
    /// Reads the ELF header and checks that the whole program header table is inside `d`.
    ///
    /// # Errors
    ///
    /// [`Error::BadMagic`] or [`Error::Truncated`] from the ELF header, [`Error::Missing`] when there are no
    /// program headers, [`Error::Malformed`] when `e_phentsize` is smaller than the class's program header,
    /// [`Error::OutOfRange`] when the table is not inside `d`.
    pub fn parse(d: &'a [u8]) -> Result<Self, Error> {
        let header = ElfHeader::parse(d)?;
        let e = header.endian;
        let (phoff, entsize, count, min) = if header.bits == 64 {
            (u64_e(d, 32, e)?, u16_e(d, 54, e)?, u16_e(d, 56, e)?, PHDR64)
        } else {
            (
                u64::from(u32_e(d, 28, e)?),
                u16_e(d, 42, e)?,
                u16_e(d, 44, e)?,
                PHDR32,
            )
        };
        if count == 0 {
            return Err(Error::Missing);
        }
        let entry_size = usize::from(entsize);
        if entry_size < min {
            return Err(Error::Malformed);
        }
        let table = usize::try_from(phoff).map_err(|_| Error::OutOfRange)?;
        let total = entry_size
            .checked_mul(usize::from(count))
            .ok_or(Error::OutOfRange)?;
        slice(d, table, total).map_err(|_| Error::OutOfRange)?;
        Ok(Self {
            data: d,
            header,
            table,
            entry_size,
            count,
        })
    }

    /// The ELF header fields.
    #[must_use]
    pub const fn header(&self) -> &ElfHeader {
        &self.header
    }

    /// `e_entry`.
    #[must_use]
    pub const fn entry(&self) -> u64 {
        self.header.entry
    }

    /// The number of program headers.
    #[must_use]
    pub const fn segment_count(&self) -> u16 {
        self.count
    }

    /// The `index`th program header, or `None` past the table.
    #[must_use]
    pub fn segment(&self, index: u16) -> Option<Segment> {
        if index >= self.count {
            return None;
        }
        let at = self.table + usize::from(index) * self.entry_size;
        let d = self.data;
        let e = self.header.endian;
        if self.header.bits == 64 {
            Some(Segment {
                kind: u32_e(d, at, e).ok()?,
                flags: u32_e(d, at + 4, e).ok()?,
                offset: u64_e(d, at + 8, e).ok()?,
                vaddr: u64_e(d, at + 16, e).ok()?,
                paddr: u64_e(d, at + 24, e).ok()?,
                filesz: u64_e(d, at + 32, e).ok()?,
                memsz: u64_e(d, at + 40, e).ok()?,
                align: u64_e(d, at + 48, e).ok()?,
            })
        } else {
            Some(Segment {
                kind: u32_e(d, at, e).ok()?,
                offset: u64::from(u32_e(d, at + 4, e).ok()?),
                vaddr: u64::from(u32_e(d, at + 8, e).ok()?),
                paddr: u64::from(u32_e(d, at + 12, e).ok()?),
                filesz: u64::from(u32_e(d, at + 16, e).ok()?),
                memsz: u64::from(u32_e(d, at + 20, e).ok()?),
                flags: u32_e(d, at + 24, e).ok()?,
                align: u64::from(u32_e(d, at + 28, e).ok()?),
            })
        }
    }

    /// Every program header in table order.
    pub fn segments(&self) -> impl Iterator<Item = Segment> + '_ {
        (0..self.count).filter_map(|i| self.segment(i))
    }

    /// The `PT_LOAD` segments in table order.
    pub fn load_segments(&self) -> impl Iterator<Item = Segment> + '_ {
        self.segments().filter(Segment::is_load)
    }

    /// The link base: the lowest-address executable (`PF_X`) `PT_LOAD` segment with a non-zero `p_memsz`, the
    /// kernel text; when no loadable segment is executable, the lowest-address loadable one. An x86-64 SMP
    /// kernel also has a per-CPU segment linked at address 0, which is why the lowest segment overall is not
    /// taken. For the default `CONFIG_PHYSICAL_START` this is `0xffffffff81000000` over `0x1000000`. `None` when
    /// no segment loads anything.
    #[must_use]
    pub fn link_base(&self) -> Option<LinkBase> {
        let lowest = |exec_only: bool| {
            self.load_segments()
                .filter(|s| s.memsz != 0 && (!exec_only || s.flags & PF_X != 0))
                .min_by_key(|s| s.vaddr)
        };
        lowest(true).or_else(|| lowest(false)).map(|s| LinkBase {
            vaddr: s.vaddr,
            paddr: s.paddr,
        })
    }

    /// The notes of every `PT_NOTE` segment, in file order. A segment whose bytes are outside the image, or a note
    /// that overruns its segment, yields one `Err` and the reader goes on with the next segment; a note whose name
    /// is longer than [`MAX_NOTE_NAME`] yields `Err(Error::Limit)` and the reader goes on with the next note.
    ///
    /// Many program headers can name the same bytes, so a range that overlaps one already read is not read again
    /// and at most [`MAX_NOTE_SEGMENTS`] segments and [`MAX_NOTES`] items are yielded. [`Notes::truncated`] says
    /// whether anything was left out.
    #[must_use]
    pub fn notes(&self) -> Notes<'a> {
        Notes {
            vm: *self,
            next_segment: 0,
            rest: &[],
            align: 4,
            read: [(0, 0); MAX_NOTE_SEGMENTS],
            read_count: 0,
            items: 0,
            truncated: false,
        }
    }
}

/// Iterator over the notes of all `PT_NOTE` segments; see [`Vmlinux::notes`].
#[derive(Debug, Clone)]
pub struct Notes<'a> {
    vm: Vmlinux<'a>,
    next_segment: u16,
    rest: &'a [u8],
    align: u64,
    /// The file ranges of the segments read so far, as (start, end).
    read: [(u64, u64); MAX_NOTE_SEGMENTS],
    read_count: usize,
    items: usize,
    truncated: bool,
}

impl Notes<'_> {
    /// True when notes were left out: a segment that overlaps one already read, more than [`MAX_NOTE_SEGMENTS`]
    /// segments, or more than [`MAX_NOTES`] notes. Meaningful once the iterator has returned `None`.
    #[must_use]
    pub const fn truncated(&self) -> bool {
        self.truncated
    }
}

impl<'a> Iterator for Notes<'a> {
    type Item = Result<Note<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.items >= MAX_NOTES {
            if !self.rest.is_empty() || self.more_segments() {
                self.truncated = true;
            }
            return None;
        }
        while self.rest.is_empty() {
            let seg = self.next_note_segment()?;
            match seg.data(self.vm.data) {
                Ok(bytes) => {
                    if !bytes.is_empty() && !self.claim(seg.offset, seg.filesz) {
                        self.truncated = true;
                        continue;
                    }
                    // Linux writes notes with 4-byte alignment (`.balign 4`, `aligned(sizeof(Elf_Word))`); the
                    // gABI text asks for 8 in a 64-bit file. A segment that says `p_align` 8 is read with 8.
                    self.align = if seg.align == 8 { 8 } else { 4 };
                    self.rest = bytes;
                }
                Err(e) => {
                    self.items += 1;
                    return Some(Err(e));
                }
            }
        }
        self.items += 1;
        Some(self.take_note())
    }
}

impl<'a> Notes<'a> {
    fn next_note_segment(&mut self) -> Option<Segment> {
        loop {
            let s = self.vm.segment(self.next_segment)?;
            self.next_segment += 1;
            if s.kind == PT_NOTE {
                return Some(s);
            }
        }
    }

    /// True when a later `PT_NOTE` segment has bytes.
    fn more_segments(&self) -> bool {
        let mut rest = self.clone();
        core::iter::from_fn(|| rest.next_note_segment()).any(|s| s.filesz != 0)
    }

    /// Records the range of a segment that is about to be read; false when it overlaps one already read or there is
    /// no room to remember it. The caller has checked that the range is inside the image.
    fn claim(&mut self, start: u64, len: u64) -> bool {
        let end = start.saturating_add(len);
        let used = self.read.get(..self.read_count).unwrap_or(&[]);
        if used.iter().any(|&(s, e)| start < e && s < end) {
            return false;
        }
        let Some(slot) = self.read.get_mut(self.read_count) else {
            return false;
        };
        *slot = (start, end);
        self.read_count += 1;
        true
    }

    /// Reads one note and moves past it. A note that overruns the segment ends the segment.
    fn take_note(&mut self) -> Result<Note<'a>, Error> {
        let e = self.vm.header.endian;
        let r = core::mem::take(&mut self.rest);
        let namesz = u64::from(u32_e(r, 0, e)?);
        let descsz = u64::from(u32_e(r, 4, e)?);
        let kind = u32_e(r, 8, e)?;
        let up = |n: u64| (n + self.align - 1) & !(self.align - 1);
        let name_at = NOTE_HEADER;
        let desc_at = up(name_at as u64 + namesz);
        let end = desc_at + descsz;
        let to = |n: u64| usize::try_from(n).map_err(|_| Error::OutOfRange);
        if end > r.len() as u64 {
            return Err(Error::OutOfRange);
        }
        let name_raw = r
            .get(name_at..to(name_at as u64 + namesz)?)
            .ok_or(Error::OutOfRange)?;
        let desc = r.get(to(desc_at)?..to(end)?).ok_or(Error::OutOfRange)?;
        // The last note may stop short of its padding.
        self.rest = r.get(to(up(end))?..).unwrap_or(&[]);
        let name = name_raw.strip_suffix(&[0]).unwrap_or(name_raw);
        if name.len() > MAX_NOTE_NAME {
            return Err(Error::Limit);
        }
        Ok(Note {
            name,
            kind,
            desc,
            endian: e,
        })
    }
}

/// One ELF note: an owner name, a type and a descriptor. The type has meaning only with the name (gABI).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Note<'a> {
    /// The owner name without its terminating NUL (`Linux`, `Xen`, `GNU`).
    pub name: &'a [u8],
    /// `n_type`.
    pub kind: u32,
    /// The descriptor bytes, `n_descsz` of them.
    pub desc: &'a [u8],
    endian: Endian,
}

/// A note this crate knows how to read. Everything else is [`KnownNote::Unknown`] and stays raw in the [`Note`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum KnownNote<'a> {
    /// `Xen`, `XEN_ELFNOTE_PHYS32_ENTRY` (18): the 32-bit physical entry point of a PVH boot, a pointer-sized
    /// value (`pvh_start_xen - __START_KERNEL_map`).
    XenPhys32Entry(u64),
    /// `Xen`, `XEN_ELFNOTE_PHYS32_RELOC` (19): up to three 32-bit values read in this order, each absent when the
    /// descriptor stops before it. The note's presence says the kernel can relocate itself.
    XenPhys32Reloc {
        /// The required start alignment.
        align: Option<u32>,
        /// The minimum address of the image start.
        min_addr: Option<u32>,
        /// The maximum address of the image's last byte.
        max_addr: Option<u32>,
    },
    /// `Linux`, type 0x100: `CONFIG_BUILD_SALT`, without its terminating NUL.
    LinuxBuildSalt(&'a [u8]),
    /// `GNU`, type 3 (`NT_GNU_BUILD_ID`): the build id bytes.
    GnuBuildId(&'a [u8]),
    /// Any other name and type pair, including `Xen` types this crate does not decode.
    Unknown,
}

impl<'a> Note<'a> {
    /// Interprets the note when its owner, type and descriptor size match one the kernel writes.
    #[must_use]
    pub fn known(&self) -> KnownNote<'a> {
        let word = |i: usize| -> Option<u32> { u32_e(self.desc, i * 4, self.endian).ok() };
        match (self.name, self.kind) {
            (b"Xen", 18) => match self.desc.len() {
                4 => word(0).map_or(KnownNote::Unknown, |v| KnownNote::XenPhys32Entry(v.into())),
                8 => u64_e(self.desc, 0, self.endian)
                    .map_or(KnownNote::Unknown, KnownNote::XenPhys32Entry),
                _ => KnownNote::Unknown,
            },
            (b"Xen", 19) if self.desc.len() % 4 == 0 && self.desc.len() <= 12 => {
                KnownNote::XenPhys32Reloc {
                    align: word(0),
                    min_addr: word(1),
                    max_addr: word(2),
                }
            }
            (b"Linux", 0x100) => {
                let end = self
                    .desc
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(self.desc.len());
                KnownNote::LinuxBuildSalt(self.desc.get(..end).unwrap_or(&[]))
            }
            (b"GNU", 3) => KnownNote::GnuBuildId(self.desc),
            _ => KnownNote::Unknown,
        }
    }
}
