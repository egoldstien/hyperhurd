//! A hand-built FAT image: boot sector, FAT entries, directory clusters and file data, written
//! at the offsets of `docs/sources.md` S2 to S24 (typed out here, independent of the code under
//! test). Sparse, so a FAT32 volume with 65,525 clusters costs a few patches.
#![allow(
    dead_code,
    clippy::cast_possible_truncation,
    clippy::unused_self,
    clippy::items_after_statements,
    clippy::needless_range_loop
)]

use super::{Fields, K, Sparse};

pub struct Img {
    pub k: K,
    pub f: Fields,
    pub src: Sparse,
    pub fat_off: u64,
    pub root_off: u64,
    pub data_off: u64,
    pub cluster_bytes: u64,
}

impl Img {
    pub fn new(k: K, count: u32, spc: u8) -> Self {
        let f = Fields::with_clusters(k, count, spc);
        let bps = 512u64;
        let rsvd = u64::from(f.rsvd);
        let fatsz = if k == K::F32 {
            u64::from(f.fatsz32)
        } else {
            u64::from(f.fatsz16)
        };
        let fat_off = rsvd * bps;
        let root_off = fat_off + 2 * fatsz * bps;
        let root_sectors = (u64::from(f.root_ent) * 32).div_ceil(bps);
        let data_off = root_off + root_sectors * bps;
        let mut img = Self {
            k,
            src: f.source(),
            f,
            fat_off,
            root_off,
            data_off,
            cluster_bytes: u64::from(spc) * bps,
        };
        // FAT[0]: media byte in the low byte, rest set; FAT[1]: end of chain (S15).
        match k {
            K::F12 => {
                img.set_fat(0, 0x0FF8);
                img.set_fat(1, 0x0FFF);
            }
            K::F16 => {
                img.set_fat(0, 0xFFF8);
                img.set_fat(1, 0xFFFF);
            }
            K::F32 => {
                img.set_fat(0, 0x0FFF_FFF8);
                img.set_fat(1, 0x0FFF_FFFF);
                img.set_fat(2, 0x0FFF_FFFF); // the root directory, one cluster
            }
        }
        img
    }

    pub fn eoc(&self) -> u32 {
        match self.k {
            K::F12 => 0x0FFF,
            K::F16 => 0xFFFF,
            K::F32 => 0x0FFF_FFFF,
        }
    }

    /// Write FAT entry `n` into both FAT copies (S12, S13).
    pub fn set_fat(&mut self, n: u32, val: u32) {
        let fatsz = u64::from(if self.k == K::F32 {
            self.f.fatsz32
        } else {
            u32::from(self.f.fatsz16)
        }) * 512;
        for copy in 0..2u64 {
            let base = self.fat_off + copy * fatsz;
            match self.k {
                K::F16 => self
                    .src
                    .patch(base + u64::from(n) * 2, &(val as u16).to_le_bytes()),
                K::F32 => self.src.patch(base + u64::from(n) * 4, &val.to_le_bytes()),
                K::F12 => {
                    let off = base + u64::from(n) + u64::from(n) / 2;
                    let old = {
                        let mut b = [0u8; 2];
                        use fatkit::ByteSource;
                        self.src.read_at(off, &mut b).unwrap();
                        u16::from_le_bytes(b)
                    };
                    let new = if n & 1 == 1 {
                        (old & 0x000F) | ((val as u16) << 4)
                    } else {
                        (old & 0xF000) | (val as u16 & 0x0FFF)
                    };
                    self.src.patch(off, &new.to_le_bytes());
                }
            }
        }
    }

    /// Link `clusters` into one chain ending in an end-of-chain mark.
    pub fn chain(&mut self, clusters: &[u32]) {
        for w in clusters.windows(2) {
            self.set_fat(w[0], w[1]);
        }
        let last = *clusters.last().unwrap();
        let eoc = self.eoc();
        self.set_fat(last, eoc);
    }

    pub fn cluster_off(&self, n: u32) -> u64 {
        self.data_off + u64::from(n - 2) * self.cluster_bytes
    }

    pub fn put_cluster(&mut self, n: u32, bytes: &[u8]) {
        let off = self.cluster_off(n);
        self.src.patch(off, bytes);
    }

    /// Put directory entries into the fixed root (FAT12/16) or into root cluster 2 (FAT32).
    pub fn put_root(&mut self, entries: &[[u8; 32]]) {
        let bytes: Vec<u8> = entries.iter().flatten().copied().collect();
        if self.k == K::F32 {
            self.put_cluster(2, &bytes);
        } else {
            let off = self.root_off;
            self.src.patch(off, &bytes);
        }
    }

    pub fn put_dir(&mut self, cluster: u32, entries: &[[u8; 32]]) {
        let bytes: Vec<u8> = entries.iter().flatten().copied().collect();
        self.put_cluster(cluster, &bytes);
    }

    /// A short directory entry (S20).
    pub fn short(&self, name: &[u8; 11], attr: u8, first: u32, size: u32) -> [u8; 32] {
        let mut e = [0u8; 32];
        e[0..11].copy_from_slice(name);
        e[11] = attr;
        e[20..22].copy_from_slice(&((first >> 16) as u16).to_le_bytes());
        e[22..24].copy_from_slice(&0x6000u16.to_le_bytes()); // 12:00:00
        e[24..26].copy_from_slice(&0x5A21u16.to_le_bytes()); // 2025-01-01
        e[26..28].copy_from_slice(&(first as u16).to_le_bytes());
        e[28..32].copy_from_slice(&size.to_le_bytes());
        e
    }

    pub fn dot_entries(&self, this: u32, parent: u32) -> [[u8; 32]; 2] {
        [
            self.short(b".          ", 0x10, this, 0),
            self.short(b"..         ", 0x10, parent, 0),
        ]
    }
}

/// The checksum of S26, written out from the algorithm text.
pub fn lfn_sum(name: &[u8; 11]) -> u8 {
    let mut sum = 0u8;
    for &b in name {
        sum = (if sum & 1 == 1 { 0x80u8 } else { 0u8 })
            .wrapping_add(sum >> 1)
            .wrapping_add(b);
    }
    sum
}

/// Long directory entries for `long`, in file order (last part first), S24, S25, S27.
pub fn lfn_entries(long: &str, short: &[u8; 11]) -> Vec<[u8; 32]> {
    let units: Vec<u16> = long.encode_utf16().collect();
    let parts = units.len().div_ceil(13);
    let sum = lfn_sum(short);
    let mut out = Vec::new();
    for p in (0..parts).rev() {
        let mut chunk = [0xFFFFu16; 13];
        for i in 0..13 {
            let idx = p * 13 + i;
            if idx < units.len() {
                chunk[i] = units[idx];
            } else if idx == units.len() {
                chunk[i] = 0;
            }
        }
        let mut e = [0u8; 32];
        e[0] = (p as u8 + 1) | if p == parts - 1 { 0x40 } else { 0 };
        for (i, u) in chunk.iter().enumerate() {
            let off = match i {
                0..=4 => 1 + i * 2,
                5..=10 => 14 + (i - 5) * 2,
                _ => 28 + (i - 11) * 2,
            };
            e[off..off + 2].copy_from_slice(&u.to_le_bytes());
        }
        e[11] = 0x0F;
        e[13] = sum;
        out.push(e);
    }
    out
}
