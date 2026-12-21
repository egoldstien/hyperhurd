//! Long directory entries (`docs/sources.md` S24 to S28, S30): one part, the short-name checksum, and a bounded
//! streaming assembler that pairs a set of parts with the short entry that follows it.
//!
//! The assembler keeps one fixed buffer of 20 * 13 units whatever the input, and a set is used whole or not at
//! all: a damaged, out-of-order, gapped, repeated, checksum-mismatched, orphaned or cut-short set is discarded
//! and counted, never partly used.

use alloc::string::String;
use alloc::vec::Vec;

use crate::Error;
use crate::dirent::{ATTR_LONG_NAME, ATTR_LONG_NAME_MASK, DirEntry};
use crate::le;

/// UTF-16 code units in one long entry: 5 + 6 + 2 (S24).
pub const UNITS_PER_ENTRY: usize = 13;
/// Longest long name in UTF-16 code units, not counting a NUL (S28).
pub const MAX_NAME_UNITS: usize = 255;
/// Most parts in one set: 255 / 13 rounded up (derived from S28).
pub const MAX_SET_ENTRIES: usize = MAX_NAME_UNITS.div_ceil(UNITS_PER_ENTRY);
/// The flag on the ordinal of the first part in file order, the last of the set (S25, `LAST_LONG_ENTRY`).
pub const LAST_LONG_ENTRY: u8 = 0x40;

const BUF_UNITS: usize = MAX_SET_ENTRIES * UNITS_PER_ENTRY;

/// One long directory entry, decoded at the offsets of S24.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LongEntry {
    /// `LDIR_Ord`, raw: the ordinal, possibly with [`LAST_LONG_ENTRY`] set.
    pub ord: u8,
    /// The 13 UTF-16 code units: `LDIR_Name1` (5), `LDIR_Name2` (6), `LDIR_Name3` (2), in that order.
    pub units: [u16; UNITS_PER_ENTRY],
    /// `LDIR_Attr`; always `ATTR_LONG_NAME` once parsed.
    pub attr: u8,
    /// `LDIR_Type`; 0 for a name part, other values reserved. Never an error (S30).
    pub kind: u8,
    /// `LDIR_Chksum`: the checksum of the short name this set belongs to.
    pub checksum: u8,
    /// `LDIR_FstClusLO`, which must be zero (S24); see [`Self::first_cluster_is_zero`].
    pub first_cluster_lo: u16,
}

impl LongEntry {
    /// Decode a long entry from the first 32 bytes of `buf`.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] when `buf` is shorter than 32 bytes; [`Error::Invalid`] when the attribute byte is not
    /// `ATTR_LONG_NAME` under `ATTR_LONG_NAME_MASK` (S24, S30).
    pub fn parse(buf: &[u8]) -> Result<Self, Error> {
        let b = buf.get(..32).ok_or(Error::Truncated)?;
        let attr = le::u8_at(b, 11)?;
        if attr & ATTR_LONG_NAME_MASK != ATTR_LONG_NAME {
            return Err(Error::Invalid("long entry attribute"));
        }
        let mut units = [0u16; UNITS_PER_ENTRY];
        let mut slot = 0;
        for (start, count) in [(1usize, 5usize), (14, 6), (28, 2)] {
            for i in 0..count {
                units[slot] = le::u16_at(b, start + 2 * i)?;
                slot += 1;
            }
        }
        Ok(Self {
            ord: le::u8_at(b, 0)?,
            units,
            attr,
            kind: le::u8_at(b, 12)?,
            checksum: le::u8_at(b, 13)?,
            first_cluster_lo: le::u16_at(b, 26)?,
        })
    }

    /// Whether [`LAST_LONG_ENTRY`] is set: this is the first part in file order, the highest ordinal (S25).
    #[must_use]
    pub const fn is_last(&self) -> bool {
        self.ord & LAST_LONG_ENTRY != 0
    }

    /// The ordinal with [`LAST_LONG_ENTRY`] cleared; 1 for the part nearest the short entry.
    #[must_use]
    pub const fn ordinal(&self) -> u8 {
        self.ord & !LAST_LONG_ENTRY
    }

    /// Whether `LDIR_FstClusLO` is zero as S24 requires; `false` is reported, not an error.
    #[must_use]
    pub const fn first_cluster_is_zero(&self) -> bool {
        self.first_cluster_lo == 0
    }
}

/// The checksum of an 11-byte short name as stored in the directory (S26): starting from 0, for each byte rotate
/// the sum right by one bit and add the byte, modulo 256. The bytes are the on-disk ones, so a leading 0x05 stays 0x05.
#[must_use]
pub fn lfn_checksum(name: &[u8; 11]) -> u8 {
    let mut sum: u8 = 0;
    for &byte in name {
        sum = sum.rotate_right(1).wrapping_add(byte);
    }
    sum
}

/// A long name assembled from a whole, valid set of parts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LongName {
    units: Vec<u16>,
    clean_padding: bool,
}

impl LongName {
    /// The name as UTF-16 code units, not including the NUL and the 0xFFFF padding; at most 255 units.
    #[must_use]
    pub fn units(&self) -> &[u16] {
        &self.units
    }

    /// Take the code units.
    #[must_use]
    pub fn into_units(self) -> Vec<u16> {
        self.units
    }

    /// Whether everything after the NUL was 0xFFFF as S27 says it should be. A name that fills its entries has
    /// nothing after it and is clean. `false` is reported, not an error: the name still ends at the first NUL.
    #[must_use]
    pub const fn clean_padding(&self) -> bool {
        self.clean_padding
    }

    /// The name as text; an unpaired surrogate becomes U+FFFD. The raw units stay available through [`Self::units`].
    #[must_use]
    pub fn to_string_lossy(&self) -> String {
        char::decode_utf16(self.units.iter().copied())
            .map(|r| r.unwrap_or(char::REPLACEMENT_CHARACTER))
            .collect()
    }
}

/// Why a set of long entries was discarded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Discard {
    /// A part with a bad ordinal (zero, a flag outside 0x40, a repeated or extra part after ordinal 1) (S25), or a
    /// set interrupted by a long entry of another type (S24).
    Damaged,
    /// A part whose ordinal is not the one that should follow (a gap, a repeat or a swap) (S25).
    OutOfOrder,
    /// A part whose checksum differs from the others', or from the short entry's computed one (S26).
    ChecksumMismatch,
    /// Parts with no short entry after them, or a non-first part with no set open (S25).
    Orphan,
    /// A set that ended (free entry, end marker, a new set, the end of the directory) before ordinal 1 or its short entry.
    CutShort,
    /// More than 20 parts, or a name over 255 units (S28).
    TooLong,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    /// No set open.
    Idle,
    /// Parts collected, ordinal `next` is expected.
    Collecting,
    /// Ordinal 1 collected; the short entry is awaited.
    Complete,
    /// A set was discarded; parts are ignored until something that is not a part, or a new first part.
    Skipping,
}

/// Streaming assembler of long names. Feed it every directory entry in file order.
#[derive(Clone, Debug)]
pub struct Assembler {
    state: State,
    buf: [u16; BUF_UNITS],
    total: u8,
    next: u8,
    checksum: u8,
    discarded: u32,
    last_discard: Option<Discard>,
}

impl Default for Assembler {
    fn default() -> Self {
        Self::new()
    }
}

impl Assembler {
    /// An assembler with no set open.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: State::Idle,
            buf: [0; BUF_UNITS],
            total: 0,
            next: 0,
            checksum: 0,
            discarded: 0,
            last_discard: None,
        }
    }

    /// How many sets have been discarded so far (saturating).
    #[must_use]
    pub const fn discarded(&self) -> u32 {
        self.discarded
    }

    /// The reason for the most recent discard.
    #[must_use]
    pub const fn last_discard(&self) -> Option<Discard> {
        self.last_discard
    }

    fn discard(&mut self, why: Discard) {
        self.discarded = self.discarded.saturating_add(1);
        self.last_discard = Some(why);
        self.state = State::Skipping;
    }

    fn store(&mut self, part: &LongEntry) {
        // The ordinal is 1 to 20 here, so the slot is inside the buffer.
        let base = (usize::from(part.ordinal()) - 1) * UNITS_PER_ENTRY;
        self.buf[base..base + UNITS_PER_ENTRY].copy_from_slice(&part.units);
    }

    fn feed_part(&mut self, part: &LongEntry) {
        // S24: only type 0 is a part of a name. Any other entry is no error (S30) and gives no text, but it
        // does come between the parts of an open set, which must be contiguous (S25).
        if part.kind != 0 {
            if matches!(self.state, State::Collecting | State::Complete) {
                self.discard(Discard::Damaged);
            }
            return;
        }
        if part.is_last() {
            // A first part opens a new set; whatever was open never reached its short entry.
            match self.state {
                State::Collecting => self.discard(Discard::CutShort),
                State::Complete => self.discard(Discard::Orphan),
                State::Idle | State::Skipping => {}
            }
            let ordinal = part.ordinal();
            if part.ord & 0x80 != 0 || ordinal == 0 {
                self.discard(Discard::Damaged);
            } else if usize::from(ordinal) > MAX_SET_ENTRIES {
                self.discard(Discard::TooLong);
            } else {
                self.total = ordinal;
                self.checksum = part.checksum;
                self.store(part);
                self.next = ordinal - 1;
                self.state = if ordinal == 1 {
                    State::Complete
                } else {
                    State::Collecting
                };
            }
            return;
        }
        match self.state {
            State::Collecting => {
                if part.checksum != self.checksum {
                    self.discard(Discard::ChecksumMismatch);
                } else if part.ord != self.next {
                    self.discard(Discard::OutOfOrder);
                } else {
                    self.store(part);
                    self.next -= 1;
                    if self.next == 0 {
                        self.state = State::Complete;
                    }
                }
            }
            State::Complete => self.discard(Discard::Damaged),
            State::Idle => self.discard(Discard::Orphan),
            State::Skipping => {}
        }
    }

    fn finish_set(&mut self, short_name: &[u8; 11]) -> Option<LongName> {
        if lfn_checksum(short_name) != self.checksum {
            self.discard(Discard::ChecksumMismatch);
            return None;
        }
        let all = &self.buf[..usize::from(self.total) * UNITS_PER_ENTRY];
        let end = all.iter().position(|&u| u == 0).unwrap_or(all.len());
        if end == 0 {
            self.discard(Discard::Damaged);
            return None;
        }
        if end > MAX_NAME_UNITS {
            self.discard(Discard::TooLong);
            return None;
        }
        // The unit at `end` is the NUL itself; every unit after it should be 0xFFFF (S27).
        let clean_padding = all
            .get(end + 1..)
            .is_none_or(|t| t.iter().all(|&u| u == 0xFFFF));
        let name = LongName {
            units: all[..end].to_vec(),
            clean_padding,
        };
        self.state = State::Idle;
        Some(name)
    }

    /// Feed the next directory entry in file order.
    ///
    /// Returns the assembled name exactly when `entry` is a short entry that closes a whole, valid set (S25, S26).
    /// Any other entry returns `None`; a free entry, the end marker or a short entry that does not match closes
    /// the open set and counts it as discarded.
    pub fn feed(&mut self, entry: &DirEntry) -> Option<LongName> {
        match entry {
            DirEntry::Long(part) => {
                self.feed_part(part);
                None
            }
            DirEntry::Short(short) => {
                let out = match self.state {
                    State::Complete => self.finish_set(&short.raw_name),
                    State::Collecting => {
                        self.discard(Discard::CutShort);
                        None
                    }
                    State::Idle | State::Skipping => None,
                };
                self.state = State::Idle;
                out
            }
            DirEntry::End | DirEntry::Free => {
                self.finish();
                None
            }
        }
    }

    /// Tell the assembler the directory (or the stretch it was given) has ended: an open set is discarded.
    pub fn finish(&mut self) {
        match self.state {
            State::Collecting => self.discard(Discard::CutShort),
            State::Complete => self.discard(Discard::Orphan),
            State::Idle | State::Skipping => {}
        }
        self.state = State::Idle;
    }
}
