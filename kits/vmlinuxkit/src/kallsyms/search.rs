//! The search: token index, then the token table before it, then markers, count and names before that, then
//! the address table. Every candidate is checked against the next structure, and all work is charged to a
//! budget proportional to the image size.

use super::{
    AddressEncoding, AddressTable, Evidence, Kallsyms, KallsymsError, Layout, MAX_SYMBOLS,
    MIN_SYMBOLS, Mapping, Names, SeqsCheck, TableOffsets, Tokens, record, signed,
};
use crate::Endian;
use crate::bytes::{u16_e, u32_e, u64_e};
use crate::vmlinux::Vmlinux;
use core::cmp::Ordering;

/// Units of work (bytes or records looked at) allowed per image byte, and a floor for small images.
const BUDGET_PER_BYTE: u64 = 64;
const BUDGET_FLOOR: u64 = 1 << 24;
/// Token index candidates that reach the token table check before the search gives up.
const MAX_CANDIDATES: u32 = 4096;
/// The most characters of one symbol, its type letter included: the generator refuses a name of
/// `KSYM_NAME_LEN` (128 to v6.0, 512 from v6.1) or more. It bounds a token's expansion, a record's token
/// count and a record's expansion.
const MAX_EXPANDED: usize = 512;
/// The most alignment padding between two tables. Up to v4.20 the generator writes `.align 8` on 64-bit
/// and `.align 4` on 32-bit, which GNU as reads as a power of two on arm, arm64, PowerPC, MIPS and RISC-V:
/// 256 and 16 bytes.
const MAX_PAD: usize = 255;
/// The most the first symbol of a table of offsets lies above `relative_base` (`_text`): the head code before `_stext`.
const FIRST_SYMBOL_MAX: u32 = 1 << 20;
/// The table alignments tried, in bytes.
const ALIGNMENTS: [usize; 4] = [4, 8, 16, 256];
/// The bytes that 256 names records can span at most, used to bound the step between two markers.
const MAX_BLOCK_LEN: usize = 256 * (MAX_EXPANDED + 2);
const MAX_BLOCK: u64 = MAX_BLOCK_LEN as u64;
const MIN_BLOCK: u64 = 256 * 2;

pub(super) fn read_uint(d: &[u8], at: usize, e: Endian, width: u8) -> Option<u64> {
    if width == 8 {
        u64_e(d, at, e).ok()
    } else {
        u32_e(d, at, e).ok().map(u64::from)
    }
}

/// Entry `i` of `seqs_of_names`: 24 bits, always big-endian.
pub(super) fn be24(d: &[u8], at: usize, i: u32) -> Option<u32> {
    let b = d.get(at + 3 * i as usize..at + 3 * i as usize + 3)?;
    Some(u32::from_be_bytes([0, b[0], b[1], b[2]]))
}

fn align_up(x: usize, a: usize) -> usize {
    x.div_ceil(a) * a
}

fn zeros(d: &[u8], from: usize, to: usize) -> bool {
    from <= to && d.get(from..to).is_some_and(|s| s.iter().all(|&b| b == 0))
}

struct Budget(u64);

impl Budget {
    fn spend(&mut self, n: u64) -> Result<(), KallsymsError> {
        self.0 = self.0.checked_sub(n).ok_or(KallsymsError::Limit)?;
        Ok(())
    }
}

/// What the image tells about itself before any search.
struct Image<'a> {
    d: &'a [u8],
    elf: Option<Vmlinux<'a>>,
    base: Option<u64>,
}

impl Image<'_> {
    /// Whether an ELF image loads something at `address`; true for a raw image, which cannot say.
    fn loaded(&self, address: u64) -> bool {
        self.elf.as_ref().is_none_or(|elf| {
            elf.load_segments()
                .any(|s| address >= s.vaddr && address - s.vaddr < s.memsz)
        })
    }

    /// The address of file offset `at` minus `at`, and how that was learnt.
    fn delta(&self, at: usize) -> (u64, Mapping) {
        if let Some(elf) = &self.elf {
            let at = at as u64;
            if let Some(s) = elf
                .load_segments()
                .find(|s| at >= s.offset && at - s.offset < s.filesz)
            {
                return (s.vaddr.wrapping_sub(s.offset), Mapping::ElfSegments);
            }
        }
        match self.base {
            Some(b) => (b, Mapping::CallerBase),
            None => (0, Mapping::ImageRelative),
        }
    }
}

pub(super) fn find(d: &[u8], base: Option<u64>) -> Result<Kallsyms<'_>, KallsymsError> {
    let elf = Vmlinux::parse(d).ok();
    let endians: &[Endian] = match elf.as_ref().map(|v| v.header().endian) {
        Some(Endian::Little) => &[Endian::Little],
        Some(Endian::Big) => &[Endian::Big],
        None => &[Endian::Little, Endian::Big],
    };
    // A raw image does not say its width: the wider one first, unless the caller's base is a 32-bit
    // address. A place-relative table alone cannot tell the two apart.
    let pointers: &[u8] = match elf.as_ref().map(|v| v.header().bits) {
        Some(64) => &[8],
        Some(_) => &[4],
        None if base.is_some_and(|b| u32::try_from(b).is_ok()) => &[4, 8],
        None => &[8, 4],
    };
    let image = Image { d, elf, base };
    let mut budget = Budget(BUDGET_FLOOR.saturating_add(BUDGET_PER_BYTE * d.len() as u64));
    let mut error = KallsymsError::NoTokenTable;
    let mut candidates = 0;
    for &e in endians {
        let mut at = 0;
        while at + 512 <= d.len() {
            let here = at;
            at += 4;
            let Some(start) = token_index(d, here, e) else {
                continue;
            };
            candidates += 1;
            if candidates > MAX_CANDIDATES {
                return Err(KallsymsError::Limit);
            }
            let Some((table_at, tokens)) = token_table(d, here, &start, &mut budget)? else {
                continue;
            };
            if error == KallsymsError::NoTokenTable {
                error = KallsymsError::NoNames;
            }
            let found = Search {
                image: &image,
                e,
                tokens: &tokens,
                table_at,
                index_at: here,
                pointers,
            }
            .names(&mut budget, &mut error)?;
            if let Some(k) = found {
                return Ok(k);
            }
        }
    }
    Err(error)
}

/// Rule of `kallsyms_token_index`: 256 `u16`, the first 0, each at least one more than the one before.
fn token_index(d: &[u8], at: usize, e: Endian) -> Option<[u16; 256]> {
    if u16_e(d, at, e).ok()? != 0 {
        return None;
    }
    let mut out = [0u16; 256];
    let mut prev = 0;
    for (i, slot) in out.iter_mut().enumerate().skip(1) {
        let v = u16_e(d, at + 2 * i, e).ok()?;
        if v <= prev {
            return None;
        }
        prev = v;
        *slot = v;
    }
    Some(out)
}

/// Finds the 256 NUL-terminated strings that the index at `index_at` points into, ending just before it.
fn token_table<'a>(
    d: &'a [u8],
    index_at: usize,
    start: &[u16; 256],
    budget: &mut Budget,
) -> Result<Option<(usize, Tokens<'a>)>, KallsymsError> {
    let last = usize::from(start[255]);
    let Some(mut at) = index_at.checked_sub(last + 1).map(|x| x / 4 * 4) else {
        return Ok(None);
    };
    let low = index_at.saturating_sub(last + 1 + MAX_EXPANDED + MAX_PAD);
    loop {
        budget.spend(1)?;
        if let Some(tokens) = check_table(d, at, index_at, start, budget)? {
            return Ok(Some((at, tokens)));
        }
        if at < 4 || at - 4 < low {
            return Ok(None);
        }
        at -= 4;
    }
}

fn check_table<'a>(
    d: &'a [u8],
    at: usize,
    index_at: usize,
    start: &[u16; 256],
    budget: &mut Budget,
) -> Result<Option<Tokens<'a>>, KallsymsError> {
    let Some(table) = d.get(at..index_at) else {
        return Ok(None);
    };
    // Cheap first: every string but the last ends in a NUL where the index says.
    let ends = |i: usize| table.get(usize::from(start[i]) - 1) == Some(&0);
    if !(1..256).all(ends) {
        return Ok(None);
    }
    budget.spend(table.len() as u64)?;
    Ok(check_strings(table, start))
}

fn check_strings<'a>(table: &'a [u8], start: &[u16; 256]) -> Option<Tokens<'a>> {
    let mut len = [0u16; 256];
    for i in 0..255 {
        len[i] = start[i + 1] - start[i] - 1;
    }
    let last = usize::from(start[255]);
    let tail = table.get(last..)?;
    let n = tail.iter().take(MAX_EXPANDED + 1).position(|&b| b == 0)?;
    len[255] = u16::try_from(n).ok()?;
    let end = last + n + 1;
    if table.len() - end > MAX_PAD || !zeros(table, end, table.len()) {
        return None;
    }
    let mut single = 0;
    for code in 0..256 {
        let from = usize::from(start[code]);
        let s = table.get(from..from + usize::from(len[code]))?;
        if s.len() > MAX_EXPANDED || !s.iter().all(u8::is_ascii_graphic) {
            return None;
        }
        // A code that stands for one character stands for itself.
        if let [c] = s {
            if usize::from(*c) != code {
                return None;
            }
            single += 1;
        }
    }
    (single >= 8).then_some(Tokens {
        table: &table[..end],
        start: *start,
        len,
    })
}

struct Search<'s, 'a> {
    image: &'s Image<'a>,
    e: Endian,
    tokens: &'s Tokens<'a>,
    table_at: usize,
    index_at: usize,
    pointers: &'s [u8],
}

/// The names and where the space between the markers and the token table went.
#[derive(Clone, Copy)]
struct Core {
    num_syms: usize,
    names: Names,
    /// `seqs_of_names` of v6.2 and v6.3, between the markers and the token table.
    seqs_between: Option<usize>,
}

/// One address table to try.
#[derive(Clone, Copy)]
struct Hypothesis {
    layout: Layout,
    encoding: AddressEncoding,
    pointer: u8,
    table: AddressTable,
    at: usize,
    base_at: Option<usize>,
    seqs: Option<usize>,
}

/// The best hypothesis so far.
#[derive(Clone, Copy)]
struct Best {
    /// The name check, then whether a kernel can have written the table (see `unlikely`), then whether the first
    /// symbol lies in a raw image placed at the caller's base, then whether it is on a page boundary.
    rank: (u8, bool, bool, bool),
    hypothesis: Hypothesis,
    seqs: SeqsCheck,
    mapping: Mapping,
    /// Another hypothesis of the same rank decodes other addresses.
    tied: bool,
}

/// Whether a symbol count can belong to `markers` markers, one for every 256 symbols.
fn plausible_count(count: u64, markers: usize) -> bool {
    let markers = markers as u64;
    (256 * (markers - 1) + 1..=256 * markers).contains(&count)
        && (u64::from(MIN_SYMBOLS)..=u64::from(MAX_SYMBOLS)).contains(&count)
}

impl<'a> Search<'_, 'a> {
    /// Walks back from the token table over the markers, tries each position that starts a plausible run.
    fn names(
        &self,
        budget: &mut Budget,
        error: &mut KallsymsError,
    ) -> Result<Option<Kallsyms<'a>>, KallsymsError> {
        let d = self.image.d;
        let cap = usize::try_from(MAX_SYMBOLS).map_or(d.len() / 2, |m| m.min(d.len() / 2));
        for width in [4u8, 8] {
            if width == 8 && !self.pointers.contains(&8) {
                continue;
            }
            let w = usize::from(width);
            let reach = 3 * cap + (cap / 256 + 1) * w + 64;
            let low = self.table_at.saturating_sub(reach);
            let Some(mut at) = self.table_at.checked_sub(w).map(|x| x / 4 * 4) else {
                continue;
            };
            loop {
                budget.spend(1)?;
                if read_uint(d, at, self.e, width) == Some(0) {
                    if let Some(k) = self.markers(at, width, cap, budget, error)? {
                        return Ok(Some(k));
                    }
                }
                if at < 4 || at - 4 < low {
                    break;
                }
                at -= 4;
            }
        }
        Ok(None)
    }

    /// `at` holds 0: measures the run of markers that starts there, then looks for the count and names.
    fn markers(
        &self,
        at: usize,
        width: u8,
        cap: usize,
        budget: &mut Budget,
        error: &mut KallsymsError,
    ) -> Result<Option<Kallsyms<'a>>, KallsymsError> {
        let d = self.image.d;
        let w = usize::from(width);
        let mut run = 1usize;
        let mut prev = 0u64;
        while at + (run + 1) * w <= self.table_at && run <= cap / 256 {
            let Some(v) = read_uint(d, at + run * w, self.e, width) else {
                break;
            };
            if v < prev + MIN_BLOCK || v > prev + MAX_BLOCK {
                break;
            }
            prev = v;
            run += 1;
        }
        budget.spend(run as u64)?;
        // The bytes after the run can look like one more marker, so also try a shorter run.
        for markers in (run.saturating_sub(2).max(1)..=run).rev() {
            let end = at + markers * w;
            let gap = self.table_at - end;
            let adjacent = gap <= MAX_PAD && zeros(d, end, self.table_at);
            let seqs_fit =
                gap >= 768 * (markers - 1) + 3 && gap <= 768 * markers + MAX_PAD + MAX_PAD;
            if !adjacent && !seqs_fit {
                continue;
            }
            let Some(last) = read_uint(d, at + (markers - 1) * w, self.e, width)
                .and_then(|v| usize::try_from(v).ok())
            else {
                continue;
            };
            let Some(names_max) = at.checked_sub(last + 2) else {
                continue;
            };
            let names_min = at.saturating_sub(last + MAX_BLOCK_LEN + MAX_PAD);
            let Some(mut p) = names_max.checked_sub(w).map(|x| x / 4 * 4) else {
                continue;
            };
            loop {
                budget.spend(1)?;
                if let Some(count) = read_uint(d, p, self.e, width) {
                    if plausible_count(count, markers) {
                        let Ok(count) = u32::try_from(count) else {
                            break;
                        };
                        if let Some(k) =
                            self.records(p, at, width, markers, count, adjacent, budget, error)?
                        {
                            return Ok(Some(k));
                        }
                    }
                }
                if p < 4 || p - 4 + w < names_min {
                    break;
                }
                p -= 4;
            }
        }
        Ok(None)
    }

    /// A count at `num_syms`: the names follow it after padding, and must end at the markers.
    #[allow(clippy::too_many_arguments)]
    fn records(
        &self,
        num_syms: usize,
        markers_at: usize,
        width: u8,
        markers: usize,
        count: u32,
        adjacent: bool,
        budget: &mut Budget,
        error: &mut KallsymsError,
    ) -> Result<Option<Kallsyms<'a>>, KallsymsError> {
        let d = self.image.d;
        let after = num_syms + usize::from(width);
        let mut tried = 0;
        for a in ALIGNMENTS {
            let start = align_up(after, a);
            if start == tried || !zeros(d, after, start) {
                continue;
            }
            tried = start;
            let names = Names {
                at: start,
                markers: markers_at,
                marker_bytes: width,
                count,
            };
            if !self.walk(&names, markers, budget)? {
                continue;
            }
            let seqs_between = if adjacent {
                None
            } else {
                let size = 3 * count as usize;
                let found = [4, 8, 16].into_iter().find_map(|a| {
                    let at = self.table_at.checked_sub(align_up(size, a))?;
                    let end = markers_at + markers * usize::from(width);
                    (at >= end
                        && at - end <= MAX_PAD
                        && zeros(d, end, at)
                        && zeros(d, at + size, self.table_at))
                    .then_some(at)
                });
                let Some(q) = found else {
                    continue;
                };
                Some(q)
            };
            let core = Core {
                num_syms,
                names,
                seqs_between,
            };
            if let Some(k) = self.addresses(&core, budget)? {
                return Ok(Some(k));
            }
            *error = KallsymsError::NoAddresses { symbols: count };
        }
        Ok(None)
    }

    /// Whether `count` records from the start land on every marker and end just before the markers.
    fn walk(
        &self,
        names: &Names,
        markers: usize,
        budget: &mut Budget,
    ) -> Result<bool, KallsymsError> {
        let d = self.image.d;
        let t = self.tokens;
        let mut at = names.at;
        for i in 0..names.count {
            if i.trailing_zeros() >= 8 {
                let k = (i >> 8) as usize;
                if k >= markers || names.marker(d, self.e, k) != Some((at - names.at) as u64) {
                    return Ok(false);
                }
            }
            budget.spend(1)?;
            let Some((len, prefix)) = record(d, at) else {
                return Ok(false);
            };
            let from = at + prefix;
            // Every token is at least one character, so more tokens than characters allowed is too long.
            if len == 0 || len > MAX_EXPANDED || from + len > names.markers {
                return Ok(false);
            }
            budget.spend(len as u64)?;
            let codes = &d[from..from + len];
            let first = t.get(codes[0]);
            // A type letter (or `?`), then at least one more character.
            if !first
                .first()
                .is_some_and(|c| c.is_ascii_alphabetic() || *c == b'?')
                || (first.len() < 2 && len < 2)
                || codes.iter().any(|&c| t.len[usize::from(c)] == 0)
                || t.expanded_len(codes) > MAX_EXPANDED
            {
                return Ok(false);
            }
            at = from + len;
        }
        Ok(names.markers - at <= MAX_PAD && zeros(d, at, names.markers))
    }

    /// Tries every address table the two layouts allow and keeps the best that passes its rule.
    fn addresses(
        &self,
        core: &Core,
        budget: &mut Budget,
    ) -> Result<Option<Kallsyms<'a>>, KallsymsError> {
        let mut best: Option<Best> = None;
        let mut passed = 0;
        for &pointer in self.pointers {
            if core.names.marker_bytes == 8 && pointer != 8 {
                continue;
            }
            if core.seqs_between.is_none() {
                self.count_first(core, pointer, budget, &mut best, &mut passed)?;
            }
            self.addresses_first(core, pointer, budget, &mut best, &mut passed)?;
        }
        if best.is_some_and(|b| b.tied) {
            return Err(KallsymsError::Ambiguous {
                symbols: core.names.count,
            });
        }
        Ok(best.map(|b| {
            let h = b.hypothesis;
            let relative_base = h
                .base_at
                .and_then(|at| read_uint(self.image.d, at, self.e, h.pointer));
            Kallsyms {
                image: self.image.d,
                tokens: *self.tokens,
                #[cfg(feature = "alloc")]
                base: self.image.base,
                names: core.names,
                table: h.table,
                offsets: TableOffsets {
                    num_syms: core.num_syms,
                    names: core.names.at,
                    markers: core.names.markers,
                    token_table: self.table_at,
                    token_index: self.index_at,
                    addresses: h.at,
                    relative_base: h.base_at,
                    seqs_of_names: h.seqs,
                },
                evidence: Evidence {
                    layout: h.layout,
                    encoding: h.encoding,
                    endian: self.e,
                    pointer_bytes: h.pointer,
                    count_bytes: core.names.marker_bytes,
                    seqs: b.seqs,
                    relative_base,
                    mapping: b.mapping,
                    hypotheses: passed,
                },
            }
        }))
    }

    /// v6.4 on: the table follows the token index.
    fn count_first(
        &self,
        core: &Core,
        pointer: u8,
        budget: &mut Budget,
        best: &mut Option<Best>,
        passed: &mut u32,
    ) -> Result<(), KallsymsError> {
        let d = self.image.d;
        let n = core.names.count as usize;
        let p = usize::from(pointer);
        let index_end = self.index_at + 512;
        let mut tried = 0;
        for a in [4, p, 16] {
            let at = align_up(index_end, a);
            if at == tried || !zeros(d, index_end, at) {
                continue;
            }
            tried = at;
            let mut try_one = |encoding, table, base_at, seqs| {
                self.consider(
                    core,
                    Hypothesis {
                        layout: Layout::CountFirst,
                        encoding,
                        pointer,
                        table,
                        at,
                        base_at,
                        seqs: Some(seqs),
                    },
                    budget,
                    best,
                    passed,
                )
            };
            // v4.6 to v6.19: offsets, relative_base, seqs. `relative_base` is a pointer and aligned as one: with an
            // odd count, 4-byte alignment would read the padding and half of it.
            let base_at = align_up(at + 4 * n, p);
            if let Some(base) = read_uint(d, base_at, self.e, pointer) {
                let seqs = align_up(base_at + p, a);
                for percpu in [false, true] {
                    let encoding = if percpu {
                        AddressEncoding::BaseRelativePercpu
                    } else {
                        AddressEncoding::BaseRelative
                    };
                    let base = self.effective_base(base);
                    let table = AddressTable::Base { at, base, percpu };
                    try_one(encoding, table, Some(base_at), seqs)?;
                }
            }
            // v7.0 on: seqs follow the offsets directly.
            let seqs = align_up(at + 4 * n, 4);
            let (delta, _) = self.image.delta(at);
            try_one(
                AddressEncoding::PlaceRelative,
                AddressTable::Place { at, delta },
                None,
                seqs,
            )?;
            if pointer == 4 {
                try_one(
                    AddressEncoding::Absolute32,
                    AddressTable::Absolute32 { at },
                    None,
                    seqs,
                )?;
            }
            // Up to v6.10 without base-relative offsets: pointer-width addresses, seqs.
            try_one(
                AddressEncoding::Absolute,
                AddressTable::Absolute { at, width: pointer },
                None,
                align_up(at + p * n, a),
            )?;
        }
        Ok(())
    }

    /// Up to v6.3: offsets and `relative_base`, or addresses, end just before the count.
    fn addresses_first(
        &self,
        core: &Core,
        pointer: u8,
        budget: &mut Budget,
        best: &mut Option<Best>,
        passed: &mut u32,
    ) -> Result<(), KallsymsError> {
        let d = self.image.d;
        let n = core.names.count as usize;
        let p = usize::from(pointer);
        let end = core.num_syms;
        let mut tried = 0;
        for a in [p, 16, 256] {
            let Some(last) = end.checked_sub(p).map(|x| x / a * a) else {
                continue;
            };
            if last == tried {
                continue;
            }
            tried = last;
            // relative_base and the offsets before it.
            let relative = read_uint(d, last, self.e, pointer)
                .zip(last.checked_sub(align_up(4 * n, a)))
                .filter(|&(_, at)| zeros(d, last + p, end) && zeros(d, at + 4 * n, last));
            if let Some((base, at)) = relative {
                let base = self.effective_base(base);
                for percpu in [false, true] {
                    let encoding = if percpu {
                        AddressEncoding::BaseRelativePercpu
                    } else {
                        AddressEncoding::BaseRelative
                    };
                    self.consider(
                        core,
                        Hypothesis {
                            layout: Layout::AddressesFirst,
                            encoding,
                            pointer,
                            table: AddressTable::Base { at, base, percpu },
                            at,
                            base_at: Some(last),
                            seqs: core.seqs_between,
                        },
                        budget,
                        best,
                        passed,
                    )?;
                }
            }
            // Pointer-width addresses.
            let absolute = end
                .checked_sub(align_up(p * n, a))
                .map(|x| x / a * a)
                .filter(|&at| zeros(d, at + p * n, end));
            if let Some(at) = absolute {
                self.consider(
                    core,
                    Hypothesis {
                        layout: Layout::AddressesFirst,
                        encoding: AddressEncoding::Absolute,
                        pointer,
                        table: AddressTable::Absolute { at, width: pointer },
                        at,
                        base_at: None,
                        seqs: core.seqs_between,
                    },
                    budget,
                    best,
                    passed,
                )?;
            }
        }
        Ok(())
    }

    /// The `relative_base` to add the offsets to. The raw s390 kernels read (Alpine 5.10.180 and 6.1.175) store the
    /// word as zero in the file, and their offsets count from the first byte of the image (the cause is not read
    /// from the kernel source; it looks like a relocation applied after load). In a raw image whose first byte the
    /// caller placed, the caller's base stands in for such a word. An ELF image keeps what it stores.
    fn effective_base(&self, stored: u64) -> u64 {
        match self.image.base {
            Some(b) if stored < 0x1000 && self.image.elf.is_none() => stored.wrapping_add(b),
            _ => stored,
        }
    }

    fn consider(
        &self,
        core: &Core,
        h: Hypothesis,
        budget: &mut Budget,
        best: &mut Option<Best>,
        passed: &mut u32,
    ) -> Result<(), KallsymsError> {
        let Some(kernel) = self.rule(core, &h, budget)? else {
            return Ok(());
        };
        // The first symbol of the kernel mapping (per-CPU symbols are not in it) must be somewhere an ELF
        // image loads; a raw image cannot say.
        let address = h.table.address(self.image.d, self.e, kernel, h.pointer);
        let Some(first) = address.filter(|&x| self.image.loaded(x)) else {
            return Ok(());
        };
        let seqs = match h.seqs {
            None => SeqsCheck::Absent,
            Some(at) => {
                if self.name_order(core, at, false, budget)?
                    || self.name_order(core, at, true, budget)?
                {
                    SeqsCheck::Verified
                } else {
                    SeqsCheck::Mismatch
                }
            }
        };
        let aligned = first != 0 && first.trailing_zeros() >= 12;
        // A table that follows the token index shares its position with seqs_of_names. Without the name
        // check, only a first symbol on a page boundary still tells a table from bytes that happen to rise.
        if seqs == SeqsCheck::Mismatch && h.layout == Layout::CountFirst && !aligned {
            return Ok(());
        }
        *passed += 1;
        let at_base = self.image.elf.is_none()
            && self.image.base.is_some_and(|b| {
                first
                    .checked_sub(b)
                    .is_some_and(|off| off < self.image.d.len() as u64)
            });
        let rank = (
            match seqs {
                SeqsCheck::Verified => 2,
                SeqsCheck::Absent => 1,
                SeqsCheck::Mismatch => 0,
            },
            !self.unlikely(core, &h, first),
            at_base,
            aligned,
        );
        match best {
            Some(b) if rank < b.rank => {}
            Some(b) if rank == b.rank => {
                if !b.tied {
                    b.tied = !self.same_addresses(core, &b.hypothesis, &h, budget)?;
                }
            }
            _ => {
                let mapping = match h.table {
                    AddressTable::Place { at, .. } => self.image.delta(at).1,
                    AddressTable::Base { base, .. }
                        if h.base_at
                            .and_then(|at| read_uint(self.image.d, at, self.e, h.pointer))
                            != Some(base) =>
                    {
                        Mapping::CallerBase
                    }
                    _ => Mapping::Stored,
                };
                *best = Some(Best {
                    rank,
                    hypothesis: h,
                    seqs,
                    mapping,
                    tied: false,
                });
            }
        }
        Ok(())
    }

    /// Readings that pass the rules and no kernel writes: per-CPU offsets anywhere but little-endian 64-bit
    /// (`KALLSYMS_ABSOLUTE_PERCPU` is x86-64 SMP only), a 32-bit absolute table that starts at address 0 (what
    /// base-relative offsets look like), and a padded 32-bit `relative_base` read as 64-bit. Of the readings with the
    /// same name check they rank last; one that stands alone is still reported.
    fn unlikely(&self, core: &Core, h: &Hypothesis, first: u64) -> bool {
        let foreign_percpu = h.encoding == AddressEncoding::BaseRelativePercpu
            && (h.pointer != 8 || self.e != Endian::Little);
        let from_zero = matches!(
            h.encoding,
            AddressEncoding::Absolute | AddressEncoding::Absolute32
        ) && h.pointer == 4
            && first == 0;
        foreign_percpu || from_zero || self.padded_word(core, h)
    }

    /// Whether an 8-byte `relative_base` is really a 32-bit word and the zero padding after it: up to v4.20 a
    /// 32-bit kernel pads it to 16 bytes on arm, MIPS and PowerPC, which leaves one half of the wide reading zero
    /// and twelve bytes before the count. A 64-bit big-endian base whose low half is zero is kept when its high
    /// half is `PowerPC`'s 0xc0000000, where the bytes do not tell the two apart.
    fn padded_word(&self, core: &Core, h: &Hypothesis) -> bool {
        let (Layout::AddressesFirst, 8, Some(at)) = (h.layout, h.pointer, h.base_at) else {
            return false;
        };
        let Some(base) = read_uint(self.image.d, at, self.e, 8) else {
            return false;
        };
        let zero_half = match self.e {
            Endian::Little => base >> 32 == 0,
            Endian::Big => base.trailing_zeros() >= 32 && base != 0xc000_0000_0000_0000,
        };
        zero_half && core.num_syms - at >= 16
    }

    /// Whether two hypotheses give every symbol the same address. A 4 and an 8-byte reading of one table
    /// are compared in their low 32 bits.
    fn same_addresses(
        &self,
        core: &Core,
        a: &Hypothesis,
        b: &Hypothesis,
        budget: &mut Budget,
    ) -> Result<bool, KallsymsError> {
        let mask = if a.pointer == 4 || b.pointer == 4 {
            u64::from(u32::MAX)
        } else {
            u64::MAX
        };
        budget.spend(u64::from(core.names.count))?;
        Ok((0..core.names.count).all(|i| {
            let of = |h: &Hypothesis| h.table.address(self.image.d, self.e, i, h.pointer);
            of(a).map(|x| x & mask) == of(b).map(|x| x & mask)
        }))
    }

    /// The rule of the encoding: the decoded addresses never go down (the table is in address order).
    /// `Some` is the index of the first symbol of the kernel mapping.
    fn rule(
        &self,
        core: &Core,
        h: &Hypothesis,
        budget: &mut Budget,
    ) -> Result<Option<u32>, KallsymsError> {
        let d = self.image.d;
        let n = core.names.count;
        if let AddressTable::Base { base, .. } = h.table {
            // A relative base is an address in the kernel mapping, never a small number.
            if base < 0x1000 {
                return Ok(None);
            }
        }
        let mut prev = 0u64;
        let mut rose = false;
        let mut negative = None;
        // Place-relative entries that are all alike (zero fill) would still decode in rising order.
        if let AddressTable::Place { at, .. } = h.table {
            let entry = |i: u32| u32_e(d, at + 4 * i as usize, self.e).ok();
            budget.spend(u64::from(n))?;
            if n > 1 && (1..n).all(|i| entry(i) == entry(0)) {
                return Ok(None);
            }
        }
        for i in 0..n {
            budget.spend(1)?;
            let v = match h.table {
                AddressTable::Base {
                    at, percpu: false, ..
                } => {
                    let Ok(v) = u32_e(d, at + 4 * i as usize, self.e) else {
                        return Ok(None);
                    };
                    // relative_base is `_text`, and the first symbol is at it or a little after: without
                    // `KALLSYMS_ALL` the table starts at `_stext`, 0x400 bytes on in Debian's 4.19 MIPS kernel.
                    if i == 0 && v >= FIRST_SYMBOL_MAX {
                        return Ok(None);
                    }
                    u64::from(v)
                }
                AddressTable::Base {
                    at, percpu: true, ..
                } => {
                    let Ok(v) = u32_e(d, at + 4 * i as usize, self.e) else {
                        return Ok(None);
                    };
                    if signed(v) < 0 {
                        // The first relative symbol is at the base itself, stored as -1.
                        if negative.is_none() {
                            if v != u32::MAX {
                                return Ok(None);
                            }
                            negative = Some(i);
                            prev = 0;
                        }
                        u64::from(signed(v).unsigned_abs())
                    } else if negative.is_some() {
                        return Ok(None);
                    } else {
                        u64::from(v)
                    }
                }
                AddressTable::Place { .. } => {
                    let Some(v) = h.table.raw(d, self.e, i) else {
                        return Ok(None);
                    };
                    // Compare as signed: a symbol may lie before the start of a raw image.
                    v.wrapping_add(1 << 63)
                }
                _ => {
                    let Some(v) = h.table.raw(d, self.e, i) else {
                        return Ok(None);
                    };
                    v
                }
            };
            if i > 0 && v < prev {
                return Ok(None);
            }
            rose |= i > 0 && v > prev;
            prev = v;
        }
        // A table of equal values (zero fill) is no address table.
        if !rose {
            return Ok(None);
        }
        // A 32-bit address does not pass the top of the address space; the last entry is the highest.
        if h.pointer == 4
            && matches!(h.table, AddressTable::Base { .. })
            && h.table
                .raw(d, self.e, n - 1)
                .is_none_or(|v| v > u64::from(u32::MAX))
        {
            return Ok(None);
        }
        Ok(match h.table {
            // A per-CPU table with no negative entry has no kernel symbol: it is some other table.
            AddressTable::Base { percpu: true, .. } => negative,
            _ => Some(0),
        })
    }

    /// `seqs_of_names` holds, in name order, the address-order index of each symbol. Requiring (name,
    /// index) to rise strictly proves a permutation without a bitmap. `cleaned` compares names up to the
    /// first `.`, as link-time-optimised kernels before v6.4 sorted them.
    fn name_order(
        &self,
        core: &Core,
        at: usize,
        cleaned: bool,
        budget: &mut Budget,
    ) -> Result<bool, KallsymsError> {
        let (image, tokens) = (self.image.d, self.tokens);
        let name = |i: u32| {
            core.names.tokens(image, self.e, i).map(|codes| {
                codes
                    .iter()
                    .flat_map(|&code| tokens.get(code).iter().copied())
                    .skip(1)
                    .take_while(move |&b| !cleaned || b != b'.')
            })
        };
        let mut prev: Option<u32> = None;
        for k in 0..core.names.count {
            budget.spend(128)?;
            let Some(i) = be24(image, at, k).filter(|&i| i < core.names.count) else {
                return Ok(false);
            };
            if let Some(p) = prev {
                // Long equal names are work too: the characters compared, not the tokens.
                for of in [p, i] {
                    let codes = core.names.tokens(image, self.e, of);
                    budget.spend(codes.map_or(0, |c| tokens.expanded_len(c) as u64))?;
                }
                let (Some(a), Some(b)) = (name(p), name(i)) else {
                    return Ok(false);
                };
                match a.cmp(b) {
                    Ordering::Less => {}
                    Ordering::Equal if p < i => {}
                    _ => return Ok(false),
                }
            }
            prev = Some(i);
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn budget_runs_out() {
        let mut b = Budget(3);
        assert_eq!(b.spend(2), Ok(()));
        assert_eq!(b.spend(2), Err(KallsymsError::Limit));
        assert_eq!(b.spend(1), Ok(()));
        assert_eq!(b.spend(1), Err(KallsymsError::Limit));
    }

    #[test]
    fn counts_are_bounded() {
        let markers = (MAX_SYMBOLS / 256) as usize + 1;
        assert!(plausible_count(u64::from(MAX_SYMBOLS), markers - 1));
        assert!(!plausible_count(u64::from(MAX_SYMBOLS) + 1, markers));
        assert!(plausible_count(u64::from(MIN_SYMBOLS), 1));
        assert!(!plausible_count(u64::from(MIN_SYMBOLS) - 1, 1));
        assert!(!plausible_count(256, 2));
        assert!(plausible_count(257, 2));
    }
}
