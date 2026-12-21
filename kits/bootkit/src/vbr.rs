//! The boot-code extent of a FAT volume boot record.
//!
//! The volume boot code is the part of the first sector that follows the BIOS parameter block and
//! ends before the `0x55 0xAA` signature at bytes 510 and 511 (fatgen103 v1.03: bootstrap code
//! "typically" the rest of sector 0 after the BPB; the signature at 510 whatever the sector size).
//! Where the BPB ends is the end of `BS_FilSysType`: offset 54 plus 8 on FAT12 and FAT16, offset 82
//! plus 8 on FAT32 (fatgen103 v1.03, recorded by `fatkit` as S5 and S6). Which of the two layouts a
//! sector has is decided by `fatkit`, which counts clusters as fatgen103 "FAT Type Determination"
//! requires; no BPB field is read here. `fatkit` publishes the decision ([`fatkit::Kind`]) but not
//! the end of the BPB, so the two end offsets are constants of this module.
//!
//! Only offsets are reported. The code is never interpreted, identified or judged, and FAT32's
//! additional boot sectors (sector 2, the backup at `BPB_BkBootSec`) are `fatkit`'s: this module
//! reads sector 0 only.
//!
//! The NTFS boot sector ([`ntfs_code`], `vbr.ntfs.code`) is the same idea with one fixed layout: the
//! boot code is bytes 84 to 509, after the four-byte checksum field at 80 and before the signature at 510. **That
//! layout is secondary-sourced**: libyal's libfsntfs NTFS documentation, not a Microsoft document (MS-FSCC 5.3 names
//! `$Boot` and gives no layout), and the same page marks the end of the boot code as not certain. `ntfskit`
//! decides whether the sector is an NTFS boot sector at all; it publishes no boot-code offset, so 84 is a constant
//! here.

use crate::sector::{self, Jump};

/// Offset where the boot code starts on a FAT12 or FAT16 volume: `BS_FilSysType` at 54, eight bytes.
pub const FAT1216_CODE_START: usize = 62;

/// Offset where the boot code starts on a FAT32 volume: `BS_FilSysType` at 82, eight bytes.
pub const FAT32_CODE_START: usize = 90;

/// Offset of the `0x55 0xAA` signature: the boot code ends before it.
pub const CODE_END: usize = 510;

/// Which FAT variant the sector is, as `fatkit` decides it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FatKind {
    /// Fewer than 4085 data clusters.
    Fat12,
    /// 4085 to 65524 data clusters.
    Fat16,
    /// 65525 or more data clusters.
    Fat32,
}

/// Where the boot code of a FAT volume boot record lies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FatBootCode {
    /// The variant `fatkit` decided.
    pub kind: FatKind,
    /// How the first three bytes jump, in the forms fatgen103 allows.
    pub jump: Jump,
    /// First byte after the BPB: [`FAT1216_CODE_START`] or [`FAT32_CODE_START`].
    pub code_start: usize,
    /// One past the last byte of the region: [`CODE_END`].
    pub code_end: usize,
    /// First and last non-zero offset (from the start of the sector) within
    /// `code_start..code_end`, `None` when that region is all zero.
    pub extent: Option<(usize, usize)>,
}

/// Why a sector gave no boot-code extent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VbrError {
    /// Fewer than 512 bytes were supplied.
    TooShort,
    /// `fatkit` does not accept the sector as the boot sector of a FAT volume; the text is its reason.
    NotFat(&'static str),
    /// `ntfskit` does not accept the sector as the boot sector of an NTFS volume; the text is its reason.
    NotNtfs(&'static str),
}

/// The caller's first sector, presented to `fatkit` as a volume of unknown length.
///
/// `fatkit::bpb::parse` reads only the first 512 bytes, but refuses a volume whose declared size
/// exceeds its source. A caller holding one sector cannot satisfy that, so the length is reported
/// as unbounded and every read past the sector fails as truncated.
struct SectorSource<'a>(&'a [u8]);

impl fatkit::ByteSource for SectorSource<'_> {
    fn len(&self) -> u64 {
        u64::MAX
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), fatkit::Error> {
        fatkit::ByteSource::read_at(self.0, offset, buf)
    }
}

fn reason(e: fatkit::Error) -> &'static str {
    match e {
        fatkit::Error::Invalid(what)
        | fatkit::Error::Unsupported(what)
        | fatkit::Error::Corrupt(what)
        | fatkit::Error::Limit(what) => what,
        fatkit::Error::Truncated => "truncated sector",
        fatkit::Error::Source => "byte source failed",
    }
}

/// Report where the boot code of the FAT volume boot record in `sector` lies.
///
/// `sector` is sector 0 of a volume, 512 bytes or more; only its first 512 bytes are read. Nothing
/// is allocated and no declared size is used to size anything.
///
/// # Errors
///
/// [`VbrError::TooShort`] when `sector` has fewer than 512 bytes; [`VbrError::NotFat`] when
/// `fatkit` refuses it as a FAT boot sector (wrong signature, a field the layout does not permit,
/// an inconsistent geometry).
pub fn fat_code(sector: &[u8]) -> Result<FatBootCode, VbrError> {
    let facts = sector::facts(sector).ok_or(VbrError::TooShort)?;
    let parsed =
        fatkit::bpb::parse(&SectorSource(sector)).map_err(|e| VbrError::NotFat(reason(e)))?;
    let (kind, code_start) = match parsed.geometry.kind {
        fatkit::Kind::Fat12 => (FatKind::Fat12, FAT1216_CODE_START),
        fatkit::Kind::Fat16 => (FatKind::Fat16, FAT1216_CODE_START),
        fatkit::Kind::Fat32 => (FatKind::Fat32, FAT32_CODE_START),
    };
    let code = &sector[code_start..CODE_END];
    let extent = crate::mbr::code_extent(code).map(|(a, b)| (a + code_start, b + code_start));
    Ok(FatBootCode {
        kind,
        jump: facts.jump,
        code_start,
        code_end: CODE_END,
        extent,
    })
}

/// Offset where the boot code starts in an NTFS boot sector: after the checksum field (80, four bytes).
///
/// Secondary source: libyal libfsntfs, "The volume header" table (bootcode at 84, 426 bytes). Not from Microsoft.
pub const NTFS_CODE_START: usize = 84;

/// Where the boot code of an NTFS boot sector lies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NtfsBootCode {
    /// How the first three bytes jump, in the forms fatgen103 allows (NTFS volumes commonly use `EB 52 90`).
    pub jump: Jump,
    /// First byte after the BPB: [`NTFS_CODE_START`].
    pub code_start: usize,
    /// One past the last byte of the region: [`CODE_END`].
    pub code_end: usize,
    /// First and last non-zero offset (from the start of the sector) within
    /// `code_start..code_end`, `None` when that region is all zero.
    pub extent: Option<(usize, usize)>,
}

/// Report where the boot code of the NTFS boot sector in `sector` lies.
///
/// `sector` is sector 0 of a volume, 512 bytes or more; only its first 512 bytes are read. The layout of the
/// region is secondary-sourced (see the module documentation) and the end of the code is bounded by the signature,
/// not by a length the source is sure of: trailing bytes before 510 are reported as code if they are non-zero.
/// Nothing is allocated and no declared size is used to size anything.
///
/// # Errors
///
/// [`VbrError::TooShort`] when `sector` has fewer than 512 bytes; [`VbrError::NotNtfs`] when `ntfskit` refuses it
/// (wrong OEM identifier or signature, a geometry or record size the layout does not permit, an MFT outside the
/// volume the sector itself declares).
pub fn ntfs_code(sector: &[u8]) -> Result<NtfsBootCode, VbrError> {
    let facts = sector::facts(sector).ok_or(VbrError::TooShort)?;
    ntfskit::boot::BootSector::parse(sector).map_err(|e| VbrError::NotNtfs(ntfs_reason(e)))?;
    let code = &sector[NTFS_CODE_START..CODE_END];
    let extent =
        crate::mbr::code_extent(code).map(|(a, b)| (a + NTFS_CODE_START, b + NTFS_CODE_START));
    Ok(NtfsBootCode {
        jump: facts.jump,
        code_start: NTFS_CODE_START,
        code_end: CODE_END,
        extent,
    })
}

fn ntfs_reason(e: ntfskit::Error) -> &'static str {
    match e {
        ntfskit::Error::Invalid(what)
        | ntfskit::Error::Unsupported(what)
        | ntfskit::Error::Corrupt(what)
        | ntfskit::Error::Limit(what) => what,
        ntfskit::Error::Truncated => "truncated sector",
        ntfskit::Error::Source => "byte source failed",
    }
}
