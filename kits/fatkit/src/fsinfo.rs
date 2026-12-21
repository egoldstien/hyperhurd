//! The FAT32 `FSInfo` sector: two hints and nothing else (`fat.fsinfo`, `docs/sources.md` S17).
//!
//! The values are hints. They never bound a read, an index or a loop; a value that fails its
//! range check is dropped and reported through the `*_ignored` flags.

use crate::le::u32_at;
use crate::{ByteSource, Error, Geometry, Kind};

const LEAD_SIG: u32 = 0x4161_5252;
const STRUC_SIG: u32 = 0x6141_7272;
const TRAIL_SIG: u32 = 0xAA55_0000;

/// The validated hints of an `FSInfo` sector.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FsInfo {
    /// Last known free-cluster count; `None` when unknown (0xFFFFFFFF) or out of range.
    pub free_count: Option<u32>,
    /// A cluster to start looking for free clusters at; `None` when absent or not a data cluster.
    pub next_free: Option<u32>,
    /// A free count was present but larger than the cluster count, so it was dropped (S17).
    pub free_count_ignored: bool,
    /// A next-free hint was present but not a valid data cluster, so it was dropped (S17).
    pub next_free_ignored: bool,
}

/// Read the `FSInfo` sector of a FAT32 volume.
///
/// Returns `Ok(None)` when the volume has no `FSInfo` sector, the sector is not fully inside the
/// source, or any of the three signatures is wrong: in those cases there are simply no hints.
///
/// # Errors
///
/// [`Error::Source`] when the source holds the sector but cannot deliver it.
pub fn read<S: ByteSource + ?Sized>(src: &S, geo: &Geometry) -> Result<Option<FsInfo>, Error> {
    if geo.kind != Kind::Fat32 || geo.fsinfo_sector == 0 {
        return Ok(None);
    }
    let Some(off) = u64::from(geo.fsinfo_sector).checked_mul(u64::from(geo.bytes_per_sector))
    else {
        return Ok(None);
    };
    let mut sec = [0u8; 512];
    match src.read_at(off, &mut sec) {
        Ok(()) => {}
        Err(Error::Truncated) => return Ok(None),
        Err(e) => return Err(e),
    }
    if u32_at(&sec, 0)? != LEAD_SIG
        || u32_at(&sec, 484)? != STRUC_SIG
        || u32_at(&sec, 508)? != TRAIL_SIG
    {
        return Ok(None);
    }
    let free = u32_at(&sec, 488)?;
    let next = u32_at(&sec, 492)?;
    let (free_count, free_count_ignored) = if free == u32::MAX {
        (None, false)
    } else if free <= geo.cluster_count {
        (Some(free), false)
    } else {
        (None, true)
    };
    let (next_free, next_free_ignored) = if next == u32::MAX {
        (None, false)
    } else if geo.is_data_cluster(next) {
        (Some(next), false)
    } else {
        (None, true)
    };
    Ok(Some(FsInfo {
        free_count,
        next_free,
        free_count_ignored,
        next_free_ignored,
    }))
}
