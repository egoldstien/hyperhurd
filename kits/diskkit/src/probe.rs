//! What a source starts with: protective MBR check, logical block size probe and kind probe
//! (rows `gpt.protective`, `gpt.blocksize`, `probe.kind`).
//!
//! Layout facts come from `docs/sources.md` (UEFI 2.10 5.2.3, Tables 5.3 and 5.4; 5.3.1) and are inherited through
//! [`crate::mbr`], [`crate::gpt`] and [`crate::apm`], so the caveats on their byte orders recorded there apply here too.
//! Every function takes slices the caller already read; nothing here reads a source, and none panics on any input.
//!
//! APM is detected only from the partition map entry at block 1, never from block 0 alone. Block 0 says where that entry
//! is ([`apm_first_entry`]).

use crate::apm;
use crate::gpt;
use crate::mbr::{OS_TYPE_PROTECTIVE, Record, Sector};

/// Offset of the four-byte `UniqueMBRDiskSignature` (Table 5.1).
const DISK_SIGNATURE_OFFSET: usize = 440;
/// Offset of the two `Unknown` bytes (Table 5.1), which a protective MBR must leave zero (Table 5.3).
const UNKNOWN_OFFSET: usize = 444;

/// What is wrong with an MBR that carries a 0xEE record but is not a well-formed protective MBR (Tables 5.3, 5.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Defect {
    /// The protective record's `StartingLBA` is not 1.
    StartNotLba1 {
        /// The value found.
        found: u32,
    },
    /// `UniqueMBRDiskSignature` (offset 440) is not zero.
    DiskSignatureNotZero,
    /// The two `Unknown` bytes (offset 444) are not zero.
    UnknownNotZero,
    /// A record other than the protective one is not all zero although it is not a used record.
    OtherRecordNotZero {
        /// Index (0 to 3) of the record.
        index: usize,
    },
}

/// The verdict of [`check_protective`] on logical block 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protection {
    /// Fewer than 512 bytes, or the 0xAA55 signature is absent. Not fatal: the caller decides what that means.
    Missing,
    /// A valid MBR with no 0xEE record: an ordinary MBR.
    NotProtective,
    /// Exactly one 0xEE record starting at LBA 1, the other three records zero, disk signature and `Unknown` zero.
    Protective,
    /// A 0xEE record is present and the sector is otherwise a protective MBR, but one rule of Tables 5.3 and 5.4 is
    /// broken. Reported, not fatal.
    Malformed(Defect),
    /// A 0xEE record next to another used record. Hybrid MBRs are unsupported and are not interpreted.
    Hybrid,
}

/// Classifies `lba0`, the bytes of logical block 0 (at least 512 are needed; bytes past 511 are ignored), against the
/// protective MBR rules of UEFI 5.2.3: signature 0xAA55, one 0xEE record with `StartingLBA` 1, the other three records
/// zero, disk signature and `Unknown` zero. `SizeInLBA` is not checked: it depends on the disk size, which this
/// function is not given. CHS fields, the boot indicator and boot code are not checked.
#[must_use]
pub fn check_protective(lba0: &[u8]) -> Protection {
    let Ok(sector) = Sector::parse(lba0) else {
        return Protection::Missing;
    };
    let Some(protective) = sector
        .records
        .iter()
        .position(|r| r.os_type == OS_TYPE_PROTECTIVE)
    else {
        return Protection::NotProtective;
    };
    let others = || {
        sector
            .records
            .iter()
            .enumerate()
            .filter(move |&(i, _)| i != protective)
    };
    if others().any(|(_, r)| r.is_used()) {
        return Protection::Hybrid;
    }
    let zero = |at: usize, len: usize| {
        lba0.get(at..at + len)
            .is_some_and(|s| s.iter().all(|&b| b == 0))
    };
    let start = sector.records[protective].starting_lba;
    if start != 1 {
        return Protection::Malformed(Defect::StartNotLba1 { found: start });
    }
    if !zero(DISK_SIGNATURE_OFFSET, 4) {
        return Protection::Malformed(Defect::DiskSignatureNotZero);
    }
    if !zero(UNKNOWN_OFFSET, 2) {
        return Protection::Malformed(Defect::UnknownNotZero);
    }
    if let Some((index, _)) = others().find(|&(_, r)| *r != Record::default()) {
        return Protection::Malformed(Defect::OtherRecordNotZero { index });
    }
    Protection::Protective
}

/// What a source starts with, from [`probe_kind`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A 0xEE protective MBR in block 0 and a GPT header at LBA 1.
    Gpt,
    /// A valid MBR with no 0xEE record.
    Mbr,
    /// A partition map entry at block 1 and no 0xAA55 signature in block 0.
    Apm,
    /// A 0xEE record next to other used records. Unsupported; not interpreted as MBR or GPT.
    Hybrid,
    /// A 0xEE record but no valid GPT header at LBA 1. Not reported as [`Kind::Mbr`].
    ProtectiveWithoutGpt,
    /// None of the above.
    None,
}

/// The 512 bytes of the first partition map entry inside `prefix`, the first bytes of a disk: at block 1 of the map
/// block size [`apm::Layout::detect`] gives, assuming a 512-byte device block when block 0 has no `$4552`. `None` when
/// the layout is refused or the entry lies past the prefix (an 8192-byte prefix covers map blocks of up to 7680 bytes).
#[must_use]
pub fn apm_first_entry(prefix: &[u8]) -> Option<&[u8]> {
    let layout = apm::Layout::detect(prefix, prefix.get(512..)?, 512).ok()?;
    let at = usize::try_from(layout.block_size()).ok()?;
    prefix.get(at..)?.get(..apm::BLOCK_SIZE)
}

/// Says what a source starts with. GPT wins over MBR: a 0xEE record is never reported as an MBR.
///
/// Arguments, all slices the caller already read:
///
/// - `lba0`: logical block 0 (at least 512 bytes).
/// - `lba1`: logical block 1 **as a whole block** (512 or 4096 bytes, the logical block size the caller knows or got
///   from [`probe_block_size`]). It is handed to [`gpt::Header::parse`] with `read_lba` 1, which checks the reserved
///   bytes up to the end of the slice, so a short slice weakens that check. Pass `&[]` when it was not read.
/// - `apm_block1`: the Apple Partition Map's first entry, 512 bytes at block 1 of the map's own block size (use
///   [`apm_first_entry`]). With 512-byte blocks this is the same bytes as `lba1`; it is a separate argument because it
///   need not be. `None` means it was not read.
///
/// Order: a 0xEE record makes the answer [`Kind::Gpt`] (valid header at LBA 1, also when the protective MBR is
/// [`Protection::Malformed`]; use [`check_protective`] for the detail), [`Kind::Hybrid`] or
/// [`Kind::ProtectiveWithoutGpt`]. A valid MBR without one is [`Kind::Mbr`], even when `apm_block1` also parses. Only
/// when block 0 has no 0xAA55 signature is `apm_block1` tried. A GPT header with no MBR signature in block 0 is
/// [`Kind::None`]: GPT is defined here as header plus protective MBR.
///
/// The GPT header CRC is **not** checked here, on purpose: [`Kind::Gpt`] says what the source starts with, not that the
/// table is usable. A damaged primary header with a good backup is still a GPT disk; [`gpt::select`] decides validity.
#[must_use]
pub fn probe_kind(lba0: &[u8], lba1: &[u8], apm_block1: Option<&[u8]>) -> Kind {
    match check_protective(lba0) {
        Protection::Protective | Protection::Malformed(_) => {
            if gpt::Header::parse(lba1, 1).is_ok() {
                Kind::Gpt
            } else {
                Kind::ProtectiveWithoutGpt
            }
        }
        Protection::Hybrid => Kind::Hybrid,
        Protection::NotProtective => Kind::Mbr,
        Protection::Missing => {
            if apm_block1.is_some_and(|b| apm::Entry::parse(b).is_ok()) {
                Kind::Apm
            } else {
                Kind::None
            }
        }
    }
}

/// A logical block size the probe tries: the two sizes the UEFI chapter discusses (`docs/sources.md`; owner decision
/// D6 may widen the list).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockSize {
    /// 512 bytes.
    B512,
    /// 4096 bytes.
    B4096,
}

impl BlockSize {
    /// The size in bytes.
    #[must_use]
    pub const fn bytes(self) -> usize {
        match self {
            Self::B512 => 512,
            Self::B4096 => 4096,
        }
    }
}

/// The answer of [`probe_block`]: a block size, and whether the header that chose it passed its CRC.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockProbe {
    /// The logical block size.
    pub size: BlockSize,
    /// Whether the GPT header at LBA 1 of that size passed [`gpt::Header::verify_header_crc`]. `false` means the size
    /// rests on the header fields alone (a damaged primary header, or bytes that only look like one).
    pub header_crc_ok: bool,
}

/// Finds the logical block size from the first 8192 bytes of a disk. A candidate is a size for which the block at byte
/// offset `size` (LBA 1) parses with [`gpt::Header::parse`] and `read_lba` 1, so a header that does not fit the block is
/// not a candidate.
///
/// A candidate whose header CRC verifies wins over one whose CRC does not, so a stale or damaged header at one size does
/// not hide a good header at the other. Within the same class the order is 512 then 4096: fixed, not a judgment about
/// which is likelier. When no candidate passes its CRC, the first that parses is still reported, with
/// [`BlockProbe::header_crc_ok`] `false`, so that a reader can go on to the backup copy of a disk whose primary header is
/// damaged ([`gpt::select`]). A prefix shorter than 8192 bytes is fine; a size whose block does not fit in it simply does
/// not parse.
#[must_use]
pub fn probe_block(prefix: &[u8]) -> Option<BlockProbe> {
    let mut unverified = None;
    for size in [BlockSize::B512, BlockSize::B4096] {
        let n = size.bytes();
        let Some(block) = prefix.get(n..2 * n) else {
            continue;
        };
        let Ok(header) = gpt::Header::parse(block, 1) else {
            continue;
        };
        if header.verify_header_crc(block).is_ok() {
            return Some(BlockProbe {
                size,
                header_crc_ok: true,
            });
        }
        unverified.get_or_insert(BlockProbe {
            size,
            header_crc_ok: false,
        });
    }
    unverified
}

/// The size [`probe_block`] found, without saying whether its header CRC passed.
#[must_use]
pub fn probe_block_size(prefix: &[u8]) -> Option<BlockSize> {
    probe_block(prefix).map(|p| p.size)
}
