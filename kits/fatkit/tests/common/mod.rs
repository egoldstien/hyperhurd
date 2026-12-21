//! Shared test helpers: a sparse byte source and a boot-sector builder written from
//! `docs/sources.md` S2 to S8 (offsets typed out here on purpose, so the tests check the code
//! against the specification's table and not against the code's own constants).
#![allow(dead_code, clippy::cast_possible_truncation)]

use fatkit::{ByteSource, Error};

/// A source of `len` bytes: the bytes in `head` (and any `patches`), zeros everywhere else.
pub struct Sparse {
    pub len: u64,
    pub head: Vec<u8>,
    pub patches: Vec<(u64, Vec<u8>)>,
}

impl Sparse {
    pub fn new(len: u64, head: Vec<u8>) -> Self {
        Self {
            len,
            head,
            patches: Vec::new(),
        }
    }

    pub fn patch(&mut self, off: u64, bytes: &[u8]) {
        self.patches.push((off, bytes.to_vec()));
    }
}

impl ByteSource for Sparse {
    fn len(&self) -> u64 {
        self.len
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), Error> {
        let end = offset
            .checked_add(buf.len() as u64)
            .ok_or(Error::Truncated)?;
        if end > self.len {
            return Err(Error::Truncated);
        }
        buf.fill(0);
        let mut overlay = |start: u64, bytes: &[u8]| {
            let lo = start.max(offset);
            let hi = (start + bytes.len() as u64).min(end);
            if lo < hi {
                buf[(lo - offset) as usize..(hi - offset) as usize]
                    .copy_from_slice(&bytes[(lo - start) as usize..(hi - start) as usize]);
            }
        };
        overlay(0, &self.head);
        for (o, b) in &self.patches {
            overlay(*o, b);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum K {
    F12,
    F16,
    F32,
}

/// Boot-sector fields; `sector()` writes them at the offsets of S2, S5 and S6.
#[derive(Clone, Debug)]
pub struct Fields {
    pub k: K,
    pub bps: u16,
    pub spc: u8,
    pub rsvd: u16,
    pub nfats: u8,
    pub root_ent: u16,
    pub tot16: u16,
    pub tot32: u32,
    pub media: u8,
    pub fatsz16: u16,
    pub fatsz32: u32,
    pub ext_flags: u16,
    pub fsver: u16,
    pub root_clus: u32,
    pub fsinfo: u16,
    pub bkboot: u16,
    pub sig: [u8; 2],
    pub fs_type: [u8; 8],
}

impl Fields {
    /// Sectors a FAT needs to hold entries 0 to `count + 1` (S16).
    pub fn fat_sectors(k: K, count: u32, bps: u32) -> u32 {
        let entries = u64::from(count) + 2;
        let bytes = match k {
            K::F12 => (entries * 3).div_ceil(2),
            K::F16 => entries * 2,
            K::F32 => entries * 4,
        };
        u32::try_from(bytes.div_ceil(u64::from(bps))).unwrap()
    }

    /// A volume of `kind` with exactly `count` data clusters of `spc` sectors, 512-byte sectors.
    pub fn with_clusters(k: K, count: u32, spc: u8) -> Self {
        let bps = 512u32;
        let (rsvd, root_ent) = match k {
            K::F32 => (32u32, 0u32),
            _ => (1, 512),
        };
        let fatsz = Self::fat_sectors(k, count, bps);
        let root_sectors = (root_ent * 32).div_ceil(bps);
        let tot = rsvd + 2 * fatsz + root_sectors + count * u32::from(spc);
        let mut f = Self {
            k,
            bps: 512,
            spc,
            rsvd: rsvd as u16,
            nfats: 2,
            root_ent: root_ent as u16,
            tot16: 0,
            tot32: 0,
            media: 0xF8,
            fatsz16: 0,
            fatsz32: 0,
            ext_flags: 0,
            fsver: 0,
            root_clus: 2,
            fsinfo: 1,
            bkboot: 6,
            sig: [0x55, 0xAA],
            fs_type: *b"FAT     ",
        };
        if k == K::F32 {
            f.tot32 = tot;
            f.fatsz32 = fatsz;
        } else {
            f.fatsz16 = fatsz as u16;
            if tot < 0x10000 {
                f.tot16 = tot as u16;
            } else {
                f.tot32 = tot;
            }
        }
        f
    }

    pub fn total_sectors(&self) -> u64 {
        if self.tot16 != 0 {
            u64::from(self.tot16)
        } else {
            u64::from(self.tot32)
        }
    }

    pub fn sector(&self) -> Vec<u8> {
        let mut s = vec![0u8; 512];
        s[0] = 0xEB;
        s[2] = 0x90;
        s[3..11].copy_from_slice(b"MSWIN4.1");
        s[11..13].copy_from_slice(&self.bps.to_le_bytes());
        s[13] = self.spc;
        s[14..16].copy_from_slice(&self.rsvd.to_le_bytes());
        s[16] = self.nfats;
        s[17..19].copy_from_slice(&self.root_ent.to_le_bytes());
        s[19..21].copy_from_slice(&self.tot16.to_le_bytes());
        s[21] = self.media;
        s[22..24].copy_from_slice(&self.fatsz16.to_le_bytes());
        s[32..36].copy_from_slice(&self.tot32.to_le_bytes());
        if self.k == K::F32 {
            s[36..40].copy_from_slice(&self.fatsz32.to_le_bytes());
            s[40..42].copy_from_slice(&self.ext_flags.to_le_bytes());
            s[42..44].copy_from_slice(&self.fsver.to_le_bytes());
            s[44..48].copy_from_slice(&self.root_clus.to_le_bytes());
            s[48..50].copy_from_slice(&self.fsinfo.to_le_bytes());
            s[50..52].copy_from_slice(&self.bkboot.to_le_bytes());
            s[66] = 0x29;
            s[67..71].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
            s[71..82].copy_from_slice(b"NO NAME    ");
            s[82..90].copy_from_slice(b"FAT32   ");
        } else {
            s[38] = 0x29;
            s[39..43].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
            s[43..54].copy_from_slice(b"NO NAME    ");
            s[54..62].copy_from_slice(&self.fs_type);
        }
        s[510] = self.sig[0];
        s[511] = self.sig[1];
        s
    }

    /// A sparse source as long as the volume claims to be.
    pub fn source(&self) -> Sparse {
        Sparse::new(self.total_sectors() * u64::from(self.bps), self.sector())
    }
}

pub mod filesrc;
pub mod img;
pub mod real;
