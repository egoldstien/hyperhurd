//! `kallsyms` recovered from a stripped image: a search over bytes for the tables `scripts/kallsyms` emits.
//!
//! No header says where the tables are, so everything here is a heuristic (ROADMAP, "How a heuristic is
//! validated"): [`Kallsyms::evidence`] says which cross-checks passed. The layouts were read from the kernel
//! sources listed in `docs/sources.md`, "kallsyms layouts re-verified at pinned tags". Nothing allocates:
//! the result borrows the image and decodes each symbol on demand.

mod search;

use crate::Endian;
use crate::bytes::u32_e;
use core::cmp::Ordering;
use core::fmt;

/// The most symbols a count field may name: `seqs_of_names` holds 24-bit indices.
pub const MAX_SYMBOLS: u32 = 1 << 24;

/// The fewest symbols the search accepts as a table. A kernel has thousands; a shorter run of records that
/// agrees with a marker is chance.
pub const MIN_SYMBOLS: u32 = 16;

/// Why no `kallsyms` table was recovered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum KallsymsError {
    /// No 256-entry token index with a matching token table was found.
    NoTokenTable,
    /// A token table was found but no names, markers and count that agree with each other.
    NoNames,
    /// The names were recovered but no address table passed its rule.
    NoAddresses {
        /// The number of symbols in the names table.
        symbols: u32,
    },
    /// The work budget, proportional to the image size, ran out before the search ended.
    Limit,
    /// The names were recovered and two readings of the address table pass every check but give different
    /// addresses, so neither is reported.
    Ambiguous {
        /// The number of symbols in the names table.
        symbols: u32,
    },
}

impl fmt::Display for KallsymsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoTokenTable => f.write_str("no kallsyms token table was found"),
            Self::NoNames => f.write_str(
                "a token table was found, but no names, markers and symbol count that agree",
            ),
            Self::NoAddresses { symbols } => write!(
                f,
                "{symbols} symbol names were found, but no address table that passes its rule"
            ),
            Self::Limit => f.write_str("the kallsyms search reached its work budget"),
            Self::Ambiguous { symbols } => write!(
                f,
                "{symbols} symbol names were found, but more than one address table fits them"
            ),
        }
    }
}

impl core::error::Error for KallsymsError {}

/// The order of the tables in the image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Layout {
    /// Up to v6.3: the address table (and `relative_base`) come before the count.
    AddressesFirst,
    /// From v6.4: the count comes first and the address table follows the token index.
    CountFirst,
}

/// How an entry of the address table turns into an address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AddressEncoding {
    /// Pointer-width absolute addresses (`kallsyms_addresses`, up to v6.10).
    Absolute,
    /// 32-bit offsets added to `relative_base` (v4.6 to v6.19).
    BaseRelative,
    /// Offsets of v4.6 to v6.14 with `KALLSYMS_ABSOLUTE_PERCPU`: a value that is not negative is absolute,
    /// a negative value `n` is `relative_base - 1 - n`.
    BaseRelativePercpu,
    /// From v7.0: a signed offset from the entry's own address.
    PlaceRelative,
    /// From v7.0 on a 32-bit non-relocatable kernel: the 32-bit address itself.
    Absolute32,
}

/// What the name-sorted index (`seqs_of_names`, v6.2 on) said.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SeqsCheck {
    /// It is a permutation of the symbols in name order.
    Verified,
    /// Where it should be, it is not such a permutation.
    Mismatch,
    /// The layout has none (before v6.2).
    Absent,
}

/// How addresses were placed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Mapping {
    /// From the `PT_LOAD` segments of an ELF image.
    ElfSegments,
    /// From the base the caller gave.
    CallerBase,
    /// The addresses come from the table alone (absolute or `relative_base` tables of a raw image).
    Stored,
    /// Place-relative entries in a raw image with no base: addresses are offsets from the start of the image.
    ImageRelative,
}

/// What the search saw, so that a result is never presented as a parsed field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Evidence {
    /// Table order.
    pub layout: Layout,
    /// Address table encoding.
    pub encoding: AddressEncoding,
    /// Byte order of the tables.
    pub endian: Endian,
    /// Pointer width in bytes (4 or 8).
    pub pointer_bytes: u8,
    /// Width of the count and marker fields: 4, or 8 on 64-bit kernels before v4.20.
    pub count_bytes: u8,
    /// The name-order check.
    pub seqs: SeqsCheck,
    /// The stored `relative_base`, when the encoding has one.
    pub relative_base: Option<u64>,
    /// How addresses were placed.
    pub mapping: Mapping,
    /// How many address table hypotheses passed their rule.
    pub hypotheses: u32,
}

/// File offsets of the tables found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct TableOffsets {
    /// `kallsyms_num_syms`.
    pub num_syms: usize,
    /// `kallsyms_names`.
    pub names: usize,
    /// `kallsyms_markers`.
    pub markers: usize,
    /// `kallsyms_token_table`.
    pub token_table: usize,
    /// `kallsyms_token_index`.
    pub token_index: usize,
    /// `kallsyms_offsets` or `kallsyms_addresses`.
    pub addresses: usize,
    /// `kallsyms_relative_base`.
    pub relative_base: Option<usize>,
    /// `kallsyms_seqs_of_names`.
    pub seqs_of_names: Option<usize>,
}

/// The token table: 256 expansions and the index into them.
#[derive(Debug, Clone, Copy)]
struct Tokens<'a> {
    table: &'a [u8],
    start: [u16; 256],
    len: [u16; 256],
}

impl<'a> Tokens<'a> {
    fn get(&self, code: u8) -> &'a [u8] {
        let at = usize::from(self.start[usize::from(code)]);
        &self.table[at..at + usize::from(self.len[usize::from(code)])]
    }

    /// The number of characters `codes` expand to.
    fn expanded_len(&self, codes: &[u8]) -> usize {
        codes
            .iter()
            .map(|&c| usize::from(self.len[usize::from(c)]))
            .sum()
    }
}

#[derive(Debug, Clone, Copy)]
enum AddressTable {
    Place { at: usize, delta: u64 },
    Absolute32 { at: usize },
    Base { at: usize, base: u64, percpu: bool },
    Absolute { at: usize, width: u8 },
}

impl AddressTable {
    /// The entry's value: an address, or for `Place` the offset from the start of the image.
    fn raw(self, d: &[u8], e: Endian, i: u32) -> Option<u64> {
        let i = i as usize;
        match self {
            Self::Place { at, .. } => {
                let off = at + 4 * i;
                let v = i64::from(signed(u32_e(d, off, e).ok()?));
                Some((off as u64).wrapping_add_signed(v))
            }
            Self::Absolute32 { at } => u32_e(d, at + 4 * i, e).ok().map(u64::from),
            Self::Base { at, base, percpu } => {
                let v = u32_e(d, at + 4 * i, e).ok()?;
                Some(if !percpu {
                    base.wrapping_add(u64::from(v))
                } else if signed(v) >= 0 {
                    u64::from(v)
                } else {
                    // base - 1 - n, with n negative: base - 1 + |n|.
                    base.wrapping_sub(1)
                        .wrapping_add(u64::from(signed(v).unsigned_abs()))
                })
            }
            Self::Absolute { at, width } => {
                search::read_uint(d, at + usize::from(width) * i, e, width)
            }
        }
    }

    fn address(self, d: &[u8], e: Endian, i: u32, pointer_bytes: u8) -> Option<u64> {
        let v = self.raw(d, e, i)?;
        let v = match self {
            Self::Place { delta, .. } => v.wrapping_add(delta),
            _ => v,
        };
        Some(if pointer_bytes == 4 {
            v & 0xffff_ffff
        } else {
            v
        })
    }
}

/// A table entry read as the C `int` it is.
fn signed(v: u32) -> i32 {
    i32::from_ne_bytes(v.to_ne_bytes())
}

/// The length prefix of the record at `at`: the number of token bytes and the prefix width.
fn record(d: &[u8], at: usize) -> Option<(usize, usize)> {
    let b0 = usize::from(*d.get(at)?);
    if b0 & 0x80 == 0 {
        Some((b0, 1))
    } else {
        let b1 = usize::from(*d.get(at + 1)?);
        Some(((b0 & 0x7f) | (b1 << 7), 2))
    }
}

/// The names table as found.
#[derive(Debug, Clone, Copy)]
struct Names {
    at: usize,
    markers: usize,
    marker_bytes: u8,
    count: u32,
}

impl Names {
    fn marker(&self, d: &[u8], e: Endian, k: usize) -> Option<u64> {
        search::read_uint(
            d,
            self.markers + k * usize::from(self.marker_bytes),
            e,
            self.marker_bytes,
        )
    }

    /// The token bytes of record `i`, reached from the nearest marker.
    fn tokens<'a>(&self, d: &'a [u8], e: Endian, i: u32) -> Option<&'a [u8]> {
        if i >= self.count {
            return None;
        }
        let mut at = self.at + usize::try_from(self.marker(d, e, (i >> 8) as usize)?).ok()?;
        for _ in 0..(i & 0xff) {
            let (len, prefix) = record(d, at)?;
            at += prefix + len;
        }
        let (len, prefix) = record(d, at)?;
        d.get(at + prefix..at + prefix + len)
    }
}

/// A symbol name: the expansion of its tokens, without the leading type letter.
#[derive(Debug, Clone, Copy)]
pub struct Name<'a> {
    codes: &'a [u8],
    tokens: &'a Tokens<'a>,
}

impl<'a> Name<'a> {
    fn expanded(self) -> impl Iterator<Item = u8> + 'a {
        let tokens = self.tokens;
        self.codes
            .iter()
            .flat_map(move |&c| tokens.get(c).iter().copied())
    }

    /// The bytes of the name, decoded lazily.
    pub fn bytes(self) -> impl Iterator<Item = u8> + 'a {
        self.expanded().skip(1)
    }

    /// Whether the name is exactly these bytes.
    #[must_use]
    pub fn is(self, name: &[u8]) -> bool {
        self.bytes().eq(name.iter().copied())
    }

    fn cmp_bytes(self, other: &[u8]) -> Ordering {
        self.bytes().cmp(other.iter().copied())
    }
}

impl fmt::Display for Name<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use fmt::Write;
        self.bytes().try_for_each(|b| f.write_char(char::from(b)))
    }
}

/// One recovered symbol.
#[derive(Debug, Clone, Copy)]
pub struct Symbol<'a> {
    /// Position in the address-ordered table.
    pub index: u32,
    /// The `nm` type letter.
    pub kind: char,
    /// The address, placed as [`Evidence::mapping`] says.
    pub address: u64,
    /// The name.
    pub name: Name<'a>,
}

/// The `kallsyms` tables of one image.
#[derive(Clone, Copy)]
pub struct Kallsyms<'a> {
    image: &'a [u8],
    tokens: Tokens<'a>,
    names: Names,
    table: AddressTable,
    offsets: TableOffsets,
    evidence: Evidence,
    /// The base the caller gave.
    #[cfg(feature = "alloc")]
    base: Option<u64>,
}

impl fmt::Debug for Kallsyms<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Not the image: it can be tens of megabytes.
        f.debug_struct("Kallsyms")
            .field("len", &self.names.count)
            .field("evidence", &self.evidence)
            .field("offsets", &self.offsets)
            .finish_non_exhaustive()
    }
}

impl<'a> Kallsyms<'a> {
    /// Searches `image` (an uncompressed `vmlinux` ELF file or a raw kernel image) for the tables.
    ///
    /// # Errors
    ///
    /// A [`KallsymsError`] that says which table was not found, or that the work budget ran out.
    pub fn find(image: &'a [u8]) -> Result<Self, KallsymsError> {
        search::find(image, None)
    }

    /// As [`Kallsyms::find`], with the address of the first byte of a raw image. It places place-relative
    /// tables (v7.0 on) and does not change the symbol addresses of tables that store them; rebuilding an ELF
    /// file puts the image's bytes there. It is ignored for an ELF image.
    ///
    /// # Errors
    ///
    /// As [`Kallsyms::find`].
    pub fn find_with_base(image: &'a [u8], base: u64) -> Result<Self, KallsymsError> {
        search::find(image, Some(base))
    }

    /// The image the tables were found in.
    #[cfg(feature = "alloc")]
    pub(crate) const fn image(&self) -> &'a [u8] {
        self.image
    }

    /// The address of a raw image's first byte, when it is known: the caller's base, or 0 for image-relative
    /// addresses.
    #[cfg(feature = "alloc")]
    pub(crate) const fn image_base(&self) -> Option<u64> {
        match self.evidence.mapping {
            Mapping::ImageRelative => Some(0),
            _ => self.base,
        }
    }

    /// The number of symbols.
    #[must_use]
    pub const fn len(&self) -> u32 {
        self.names.count
    }

    /// Whether there are no symbols (a found table always has at least one).
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.names.count == 0
    }

    /// What the search saw.
    #[must_use]
    pub const fn evidence(&self) -> Evidence {
        self.evidence
    }

    /// Where the tables are in the image.
    #[must_use]
    pub const fn table_offsets(&self) -> TableOffsets {
        self.offsets
    }

    /// The expansion of token `code`, one of the 256 strings of the token table.
    #[must_use]
    pub fn token(&self, code: u8) -> &[u8] {
        self.tokens.get(code)
    }

    fn make<'k>(&'k self, index: u32, codes: &'k [u8]) -> Option<Symbol<'k>> {
        let name = Name {
            codes,
            tokens: &self.tokens,
        };
        let kind = char::from(name.expanded().next()?);
        let address = self.table.address(
            self.image,
            self.evidence.endian,
            index,
            self.evidence.pointer_bytes,
        )?;
        Some(Symbol {
            index,
            kind,
            address,
            name,
        })
    }

    /// The symbol at `index` in address order. Reaching it walks at most 255 records.
    #[must_use]
    pub fn symbol(&self, index: u32) -> Option<Symbol<'_>> {
        let codes = self.names.tokens(self.image, self.evidence.endian, index)?;
        self.make(index, codes)
    }

    /// Every symbol in address order, decoded as it is reached.
    pub fn symbols(&self) -> impl Iterator<Item = Symbol<'_>> + '_ {
        let mut at = self.names.at;
        (0..self.names.count).map_while(move |i| {
            let (len, prefix) = record(self.image, at)?;
            let codes = self.image.get(at + prefix..at + prefix + len)?;
            at += prefix + len;
            self.make(i, codes)
        })
    }

    /// The first symbol in name order called `name`. It uses the verified name index, else a linear walk.
    #[must_use]
    pub fn lookup(&self, name: &[u8]) -> Option<Symbol<'_>> {
        let (Some(seqs), SeqsCheck::Verified) = (self.offsets.seqs_of_names, self.evidence.seqs)
        else {
            return self.symbols().find(|s| s.name.is(name));
        };
        let (mut low, mut high) = (0, self.names.count);
        while low < high {
            let mid = low + (high - low) / 2;
            let s = self.symbol(search::be24(self.image, seqs, mid)?)?;
            if s.name.cmp_bytes(name) == Ordering::Less {
                low = mid + 1;
            } else {
                high = mid;
            }
        }
        let found = if low < self.names.count {
            Some(self.symbol(search::be24(self.image, seqs, low)?)?).filter(|s| s.name.is(name))
        } else {
            None
        };
        // A link-time-optimised kernel before v6.4 sorts without the suffix, so fall back.
        found.or_else(|| self.symbols().find(|s| s.name.is(name)))
    }

    /// The address of `_text`, or of `_stext`: the link base of the kernel text as the table records it.
    #[must_use]
    pub fn text_address(&self) -> Option<u64> {
        self.lookup(b"_text")
            .or_else(|| self.lookup(b"_stext"))
            .map(|s| s.address)
    }
}
