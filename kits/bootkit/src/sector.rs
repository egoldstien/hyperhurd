//! Facts about the first sector of a disk or volume that need no file-system knowledge.
//!
//! Offsets: UEFI 2.11 5.2.1 Table 5.1 (disk signature at 440, signature `0xAA55` at 510); FAT
//! specification v1.03 (`BS_jmpBoot` at 0, three bytes, `EB ?? 90` or `E9 ?? ??`; `BS_OEMName` at 3,
//! eight bytes; bytes 510 and 511 `0x55 0xAA`). The `NTFS    ` OEM name at offset 3 is
//! secondary-sourced (`ntfskit`). Nothing here parses a partition record or a BPB field, and the
//! boot code is never interpreted: no source read says what any boot code does.

use crate::mbr;

/// How the first three bytes jump to code, in the forms the FAT specification allows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Jump {
    /// `EB ?? 90`.
    ShortWithNop,
    /// `E9 ?? ??`.
    Near,
    /// Anything else.
    Other,
}

/// What can be said about a sector without reading a file system or a partition table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SectorFacts {
    /// Bytes 510 and 511 are `0x55 0xAA`.
    pub signature_ok: bool,
    /// The jump form at offset 0.
    pub jump: Jump,
    /// The eight bytes at offset 3 (`BS_OEMName` in a FAT volume).
    pub oem_name: [u8; 8],
    /// The OEM name is `NTFS` followed by four spaces.
    pub ntfs_oem: bool,
    /// The four bytes at offset 440 (the MBR disk signature, if this is an MBR).
    pub disk_signature_field: [u8; 4],
    /// First and last non-zero offset within the first 440 bytes, `None` when all zero.
    pub code_extent: Option<(usize, usize)>,
}

/// Report facts about `sector`, or `None` when it has fewer than 512 bytes.
#[must_use]
pub fn facts(sector: &[u8]) -> Option<SectorFacts> {
    if sector.len() < mbr::SECTOR_LEN {
        return None;
    }
    let jump = match (sector[0], sector[2]) {
        (0xEB, 0x90) => Jump::ShortWithNop,
        (0xE9, _) => Jump::Near,
        _ => Jump::Other,
    };
    let mut oem_name = [0u8; 8];
    oem_name.copy_from_slice(&sector[3..11]);
    let mut disk_signature_field = [0u8; 4];
    disk_signature_field.copy_from_slice(&sector[440..444]);
    Some(SectorFacts {
        signature_ok: sector[510] == 0x55 && sector[511] == 0xAA,
        jump,
        oem_name,
        ntfs_oem: &oem_name == b"NTFS    ",
        disk_signature_field,
        code_extent: mbr::code_extent(&sector[..mbr::BOOT_CODE_LEN]),
    })
}
