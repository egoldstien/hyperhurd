//! The decoded shape of one FAT volume: what every other module takes as its map of the volume.
//!
//! Built by [`crate::bpb`] (`fat.bpb.*`, `fat.kind`, `fat.bpb.validate`). Field meanings are
//! `docs/sources.md` S2 to S11 and S16. The struct is plain data so tests can build one by hand.

use crate::Error;

/// Which FAT variant a volume is, decided by cluster count alone (S11).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Fewer than 4085 data clusters.
    Fat12,
    /// 4085 up to 65524 data clusters.
    Fat16,
    /// 65525 or more data clusters.
    Fat32,
}

/// Validated geometry of a volume. All positions are in bytes from the start of the volume.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Geometry {
    /// FAT12, FAT16 or FAT32.
    pub kind: Kind,
    /// Bytes per sector (512, 1024, 2048 or 4096).
    pub bytes_per_sector: u32,
    /// Sectors per cluster (a power of two, 1 to 128).
    pub sectors_per_cluster: u32,
    /// Byte offset of the FAT that is read: the first one, or the active one when a FAT32 volume has
    /// mirroring disabled (S7).
    pub fat_offset: u64,
    /// Size in bytes of one FAT as the BPB states it (it may exceed what the clusters need, S16).
    pub fat_bytes: u64,
    /// Number of FAT copies.
    pub num_fats: u32,
    /// Byte offset of the fixed root directory (FAT12/16); equals `data_offset` on FAT32.
    pub root_dir_offset: u64,
    /// Size in bytes of the fixed root directory; zero on FAT32.
    pub root_dir_bytes: u64,
    /// Byte offset of cluster 2.
    pub data_offset: u64,
    /// Count of data clusters; the valid cluster numbers are `2..=cluster_count + 1` (S11).
    pub cluster_count: u32,
    /// First cluster of the root directory (FAT32); zero on FAT12/16.
    pub root_cluster: u32,
    /// Sector number of the `FSInfo` sector (FAT32), zero otherwise.
    pub fsinfo_sector: u32,
}

impl Geometry {
    /// Bytes in one cluster.
    #[must_use]
    pub fn cluster_bytes(&self) -> u64 {
        u64::from(self.bytes_per_sector) * u64::from(self.sectors_per_cluster)
    }

    /// The highest valid data cluster number (`cluster_count + 1`, S11).
    #[must_use]
    pub fn max_cluster(&self) -> u32 {
        self.cluster_count.saturating_add(1)
    }

    /// Whether `n` is a valid data cluster number.
    #[must_use]
    pub fn is_data_cluster(&self, n: u32) -> bool {
        n >= 2 && n <= self.max_cluster()
    }

    /// Byte offset of the first byte of data cluster `n` (S10).
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when `n` is not a data cluster of this volume.
    pub fn cluster_offset(&self, n: u32) -> Result<u64, Error> {
        if !self.is_data_cluster(n) {
            return Err(Error::Invalid("cluster number"));
        }
        u64::from(n - 2)
            .checked_mul(self.cluster_bytes())
            .and_then(|o| o.checked_add(self.data_offset))
            .ok_or(Error::Invalid("cluster offset"))
    }
}
