//! Reading one entry of the FAT (`fat.fat.entry`; `docs/sources.md` S12, S13, S15, S16).
//!
//! The entry for cluster `N` is read straight from the [`ByteSource`]: a source has no sector
//! boundaries, so a FAT12 entry that straddles a sector (S13) is just two adjacent bytes. One FAT is
//! read, the one at [`Geometry::fat_offset`]; the copies are not compared.

use crate::geometry::{Geometry, Kind};
use crate::{ByteSource, Error};

/// The bits of a FAT32 entry that carry the value; the top four are reserved and ignored on read (S12).
pub const FAT32_ENTRY_MASK: u32 = 0x0FFF_FFFF;

/// The two dirty-volume flags kept in `FAT[1]` of a FAT16 or FAT32 volume (S15).
///
/// They are diagnostics only: nothing in the crate changes behaviour because of them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VolumeFlags {
    /// The clean-shutdown bit: set means the volume was dismounted properly.
    pub clean_shutdown: bool,
    /// The hard-error bit: set means no disk I/O error was seen at the last mount.
    pub no_hard_error: bool,
}

/// The width in bytes of the read that fetches the entry for `kind`: the 16-bit word for FAT12 and
/// FAT16, the 32-bit word for FAT32 (S12, S13).
const fn read_width(kind: Kind) -> u64 {
    match kind {
        Kind::Fat12 | Kind::Fat16 => 2,
        Kind::Fat32 => 4,
    }
}

/// The byte offset, from the start of a FAT, of the word that holds the entry for cluster
/// `n` (S12: `N * 2` and `N * 4`; S13: `N + N / 2`).
///
/// `n` may be 0 or 1 (the two reserved entries, S15) up to [`Geometry::max_cluster`]; the entry for
/// `max_cluster` is where the FAT stops (S16).
///
/// # Errors
///
/// [`Error::Invalid`] when `n` is past `max_cluster`; [`Error::Corrupt`] when the word does not lie
/// inside the FAT as the BPB sizes it (`fat_bytes`).
pub fn entry_offset(geometry: &Geometry, n: u32) -> Result<u64, Error> {
    if n > geometry.max_cluster() {
        return Err(Error::Invalid("cluster number"));
    }
    let n = u64::from(n);
    let offset = match geometry.kind {
        Kind::Fat12 => n.checked_add(n / 2),
        Kind::Fat16 => n.checked_mul(2),
        Kind::Fat32 => n.checked_mul(4),
    }
    .ok_or(Error::Invalid("fat entry offset"))?;
    let end = offset
        .checked_add(read_width(geometry.kind))
        .ok_or(Error::Invalid("fat entry offset"))?;
    if end > geometry.fat_bytes {
        return Err(Error::Corrupt("fat entry outside the fat"));
    }
    Ok(offset)
}

/// Read the entry for cluster `n` from the FAT at [`Geometry::fat_offset`].
///
/// FAT12 takes the 16-bit word at `N + N / 2`, the low 12 bits for even `N` and the high 12 for odd
/// `N`; FAT16 the 16-bit word at `2N`; FAT32 the 32-bit word at `4N` with the top four bits masked
/// off (S12, S13). The returned value is not classified: see [`crate::chain::Link`].
///
/// Entries 0 and 1 can be read for diagnostics but are never data clusters (S15).
///
/// # Errors
///
/// [`Error::Invalid`] when `n` is past [`Geometry::max_cluster`]; [`Error::Corrupt`] when the entry
/// lies outside the FAT region; [`Error::Truncated`] when the source ends before the entry.
pub fn entry<S: ByteSource + ?Sized>(
    source: &S,
    geometry: &Geometry,
    n: u32,
) -> Result<u32, Error> {
    let within = entry_offset(geometry, n)?;
    let at = geometry
        .fat_offset
        .checked_add(within)
        .ok_or(Error::Invalid("fat entry offset"))?;
    match geometry.kind {
        Kind::Fat12 => {
            let mut word = [0_u8; 2];
            source.read_at(at, &mut word)?;
            let word = u32::from(u16::from_le_bytes(word));
            Ok(if n & 1 == 1 { word >> 4 } else { word & 0x0FFF })
        }
        Kind::Fat16 => {
            let mut word = [0_u8; 2];
            source.read_at(at, &mut word)?;
            Ok(u32::from(u16::from_le_bytes(word)))
        }
        Kind::Fat32 => {
            let mut word = [0_u8; 4];
            source.read_at(at, &mut word)?;
            Ok(u32::from_le_bytes(word) & FAT32_ENTRY_MASK)
        }
    }
}

/// The dirty-volume flags in `FAT[1]` (S15), or `None` on FAT12, which has none.
///
/// A diagnostic only. The comparison of `FAT[0]` with the media byte (S15) is
/// [`Volume::fat_media_matches`](crate::volume::Volume::fat_media_matches), since [`Geometry`] does not
/// carry the media byte.
///
/// # Errors
///
/// The errors of [`entry`] for cluster 1.
pub fn volume_flags<S: ByteSource + ?Sized>(
    source: &S,
    geometry: &Geometry,
) -> Result<Option<VolumeFlags>, Error> {
    let (clean, hard) = match geometry.kind {
        Kind::Fat12 => return Ok(None),
        Kind::Fat16 => (0x8000, 0x4000),
        Kind::Fat32 => (0x0800_0000, 0x0400_0000),
    };
    let value = entry(source, geometry, 1)?;
    Ok(Some(VolumeFlags {
        clean_shutdown: value & clean != 0,
        no_hard_error: value & hard != 0,
    }))
}
