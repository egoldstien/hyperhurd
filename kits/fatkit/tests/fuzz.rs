//! Tests of the `fat.fuzz` row of ROADMAP.md: a deterministic, seeded fuzz of the whole read path.
//!
//! Each iteration derives its own seed from `FATKIT_FUZZ_SEED` and the iteration number, damages a copy of one
//! of a few valid volumes (FAT12, FAT16, FAT32 with long names, subdirectories, fragmented files and a
//! multi-cluster directory) and runs open, `fsinfo`, `walk_with_budget`, `read_file`, `file_report`,
//! `FileReader` and `resolve` over it through a source that counts reads.
//!
//! * `FATKIT_FUZZ_ITERS`: iterations (default 1500, a few seconds in debug). One million is a release run
//!   (`cargo test --release --test fuzz`), not CI.
//! * `FATKIT_FUZZ_SEED`: the base seed (decimal or `0x` hex).
//! * `FATKIT_FUZZ_ONLY`: run just this iteration number (to replay a failure the guard printed).
//!
//! Asserted per iteration: no panic; no read request larger than 4096 bytes; no `read_file` or `FileReader`
//! result longer than the buffer, the size field, or what the volume holds; no more entries than the budget;
//! and a ceiling on source reads, derived in [`ceiling`].
#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_lossless,
    clippy::too_many_lines
)]

mod common;
use common::K;
use common::img::{Img, lfn_entries};
use fatkit::dir::Entry;
use fatkit::volume::Volume;
use fatkit::{ByteSource, Error, Geometry};
use std::cell::Cell;

// ---------------------------------------------------------------- the generator

/// `SplitMix64`: a small, well-mixed, seedable generator (no dependency).
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// A number in `0..n` (`n > 0`).
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    fn chance(&mut self, num: u64, den: u64) -> bool {
        self.below(den) < num
    }

    fn byte(&mut self) -> u8 {
        self.next() as u8
    }

    fn pick<T: Copy>(&mut self, items: &[T]) -> T {
        items[self.below(items.len() as u64) as usize]
    }
}

// ---------------------------------------------------------------- the source

/// A volume as one flat prefix of bytes (zeros after it) and a declared length, so a read costs a copy and
/// not a pass over a list of patches.
#[derive(Clone)]
struct Dense {
    len: u64,
    bytes: Vec<u8>,
}

impl Dense {
    fn read(&self, offset: u64, buf: &mut [u8]) -> Result<(), Error> {
        let end = offset
            .checked_add(buf.len() as u64)
            .ok_or(Error::Truncated)?;
        if end > self.len {
            return Err(Error::Truncated);
        }
        buf.fill(0);
        let have = self.bytes.len() as u64;
        if offset < have {
            let n = (have - offset).min(buf.len() as u64) as usize;
            buf[..n].copy_from_slice(&self.bytes[offset as usize..offset as usize + n]);
        }
        Ok(())
    }
}

/// The largest read request the crate may make: a boot or `FSInfo` sector (at most 4096 bytes). Directory
/// slots are 32, FAT entries 4, file data at most the caller's 700-byte buffer.
const MAX_READ: usize = 4096;

struct Counting<'a> {
    inner: &'a Dense,
    reads: Cell<u64>,
}

impl ByteSource for Counting<'_> {
    fn len(&self) -> u64 {
        self.inner.len
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), Error> {
        self.reads.set(self.reads.get() + 1);
        assert!(
            buf.len() <= MAX_READ,
            "a read of {} bytes at {offset}",
            buf.len()
        );
        self.inner.read(offset, buf)
    }
}

// ---------------------------------------------------------------- the valid volumes

struct Template {
    k: K,
    dense: Dense,
    /// Byte offset of FAT copy 0, the size of one FAT in bytes and the number of entries written.
    fat_off: u64,
    fat_bytes: u64,
    fat_entries: u32,
    /// The offset of every directory slot that was written, for the entry strategy.
    slots: Vec<u64>,
    /// Every slot of the root directory (of its first cluster on FAT32) and the first cluster of the
    /// many-entry directory `BIG`, for the cross-link strategy.
    root_slots: Vec<u64>,
    big: u32,
    /// Clusters handed out (valid data lives in `2..used`).
    used: u32,
}

/// Hands out clusters in a shuffled order, so that files are fragmented.
struct Alloc {
    next: u32,
}

impl Alloc {
    fn take(&mut self, n: usize, rng: &mut Rng) -> Vec<u32> {
        let mut v: Vec<u32> = (self.next..self.next + n as u32).collect();
        self.next += n as u32;
        for i in (1..v.len()).rev() {
            v.swap(i, rng.below(i as u64 + 1) as usize);
        }
        v
    }
}

fn short_alias(n: usize, ext: [u8; 3]) -> [u8; 11] {
    let mut s = *b"           ";
    let name = format!("F{n:03}~1");
    s[..name.len()].copy_from_slice(name.as_bytes());
    s[8..11].copy_from_slice(&ext);
    s
}

const LONG_NAMES: [&str; 6] = [
    "a rather long file name.txt",
    "Mixed Case Name.Data",
    "unicode \u{e9}\u{e8}\u{4e2d}\u{6587}.bin",
    "x",
    "a name that is just over twenty-six chars.dat",
    "dots.in.the.middle.of.it.tar.gz",
];

/// A file of `size` bytes in a fragmented chain, with a long name half of the time. Returns its entries.
fn make_file(
    img: &mut Img,
    alloc: &mut Alloc,
    rng: &mut Rng,
    n: usize,
    size: u32,
) -> Vec<[u8; 32]> {
    let cb = img.cluster_bytes as usize;
    let count = (size as usize).div_ceil(cb);
    let mut first = 0;
    if count > 0 {
        let clusters = alloc.take(count, rng);
        img.chain(&clusters);
        for (i, c) in clusters.iter().enumerate() {
            let chunk: Vec<u8> = (0..cb).map(|j| (i * 31 + j) as u8 ^ rng.byte()).collect();
            img.put_cluster(*c, &chunk);
        }
        first = clusters[0];
    }
    let short = short_alias(n, *b"TXT");
    let mut out = if rng.chance(1, 2) {
        lfn_entries(LONG_NAMES[n % LONG_NAMES.len()], &short)
    } else {
        Vec::new()
    };
    out.push(img.short(&short, 0x20, first, size));
    out
}

/// Write `entries` as the directory starting at `first`, spread over as many chained clusters as they need
/// (`extra` more clusters are chained and left empty); returns the offsets of the slots.
fn make_dir(
    img: &mut Img,
    alloc: &mut Alloc,
    first: Option<u32>,
    entries: &[[u8; 32]],
    slots: &mut Vec<u64>,
) {
    let per = img.cluster_bytes as usize / 32;
    let need = entries.len().div_ceil(per).max(1);
    let mut clusters = Vec::new();
    if let Some(f) = first {
        clusters.push(f);
    }
    while clusters.len() < need {
        clusters.push(alloc.next);
        alloc.next += 1;
    }
    img.chain(&clusters);
    for (i, part) in entries.chunks(per).enumerate() {
        img.put_dir(clusters[i], part);
        for j in 0..part.len() {
            slots.push(img.cluster_off(clusters[i]) + j as u64 * 32);
        }
    }
}

fn template(k: K, count: u32, spc: u8, rng: &mut Rng) -> Template {
    let mut img = Img::new(k, count, spc);
    let mut slots = Vec::new();
    let mut alloc = Alloc {
        next: if k == K::F32 { 3 } else { 2 },
    };
    // A directory inside a directory, a many-entry directory spanning clusters, and some files.
    let inner = alloc.next;
    alloc.next += 1;
    let big = alloc.next;
    alloc.next += 1;
    let mut inner_entries = img.dot_entries(inner, 0).to_vec();
    for n in 0..3 {
        let size = rng.below(1500) as u32;
        inner_entries.extend(make_file(&mut img, &mut alloc, rng, 10 + n, size));
    }
    let mut big_entries = img.dot_entries(big, 0).to_vec();
    for n in 0..45 {
        let size = rng.below(700) as u32;
        big_entries.extend(make_file(&mut img, &mut alloc, rng, 20 + n, size));
    }
    let mut root = Vec::new();
    for n in 0..4 {
        let size = [0, 1, 513, 2600][n];
        root.extend(make_file(&mut img, &mut alloc, rng, n, size));
    }
    let mut label = *b"MY VOLUME  ";
    label[0] = b'M';
    root.push(img.short(&label, 0x08, 0, 0));
    root.push(img.short(b"INNER      ", 0x10, inner, 0));
    root.push(img.short(b"BIG        ", 0x10, big, 0));
    make_dir(
        &mut img,
        &mut alloc,
        Some(inner),
        &inner_entries,
        &mut slots,
    );
    make_dir(&mut img, &mut alloc, Some(big), &big_entries, &mut slots);
    if k == K::F32 {
        make_dir(&mut img, &mut alloc, Some(2), &root, &mut slots);
    } else {
        img.put_root(&root);
        for j in 0..root.len() {
            slots.push(img.root_off + j as u64 * 32);
        }
    }
    let root_slots: Vec<u64> = if k == K::F32 {
        (0..img.cluster_bytes / 32)
            .map(|j| img.cluster_off(2) + j * 32)
            .collect()
    } else {
        (0..u64::from(img.f.root_ent))
            .map(|j| img.root_off + j * 32)
            .collect()
    };
    let mut fsinfo = [0u8; 512];
    fsinfo[0..4].copy_from_slice(&0x4161_5252u32.to_le_bytes());
    fsinfo[484..488].copy_from_slice(&0x6141_7272u32.to_le_bytes());
    fsinfo[488..492].copy_from_slice(&1234u32.to_le_bytes());
    fsinfo[492..496].copy_from_slice(&alloc.next.to_le_bytes());
    fsinfo[508..512].copy_from_slice(&0xAA55_0000u32.to_le_bytes());
    if k == K::F32 {
        img.src.patch(512, &fsinfo);
    }

    // Flatten the sparse source into a prefix.
    let end = img
        .src
        .patches
        .iter()
        .map(|(o, b)| o + b.len() as u64)
        .max()
        .unwrap()
        .max(img.src.head.len() as u64);
    assert!(end < 4 << 20, "template prefix of {end} bytes");
    let mut bytes = vec![0u8; end as usize];
    bytes[..img.src.head.len()].copy_from_slice(&img.src.head);
    for (o, b) in &img.src.patches {
        bytes[*o as usize..*o as usize + b.len()].copy_from_slice(b);
    }
    let fat_bytes = u64::from(if k == K::F32 {
        img.f.fatsz32
    } else {
        u32::from(img.f.fatsz16)
    }) * 512;
    Template {
        k,
        dense: Dense {
            len: img.src.len,
            bytes,
        },
        fat_off: img.fat_off,
        fat_bytes,
        fat_entries: count + 2,
        slots,
        root_slots,
        big,
        used: alloc.next,
    }
}

fn templates() -> Vec<Template> {
    let mut rng = Rng::new(0x7E57_7E57);
    vec![
        template(K::F12, 200, 1, &mut rng),
        template(K::F12, 1000, 4, &mut rng),
        template(K::F16, 5000, 1, &mut rng),
        template(K::F16, 30000, 2, &mut rng),
        template(K::F32, 65525, 1, &mut rng),
        template(K::F32, 70000, 8, &mut rng),
    ]
}

// ---------------------------------------------------------------- the damage

fn put_le(bytes: &mut [u8], off: usize, width: usize, v: u64) {
    if off + width <= bytes.len() {
        bytes[off..off + width].copy_from_slice(&v.to_le_bytes()[..width]);
    }
}

/// Write FAT entry `n` of `kind` into the FAT at `base` (S12, S13, typed here as in `tests/common/img.rs`).
fn set_entry(bytes: &mut [u8], k: K, base: u64, n: u32, val: u32) {
    let n = u64::from(n);
    match k {
        K::F16 => put_le(bytes, (base + n * 2) as usize, 2, u64::from(val)),
        K::F32 => put_le(bytes, (base + n * 4) as usize, 4, u64::from(val)),
        K::F12 => {
            let off = (base + n + n / 2) as usize;
            if off + 2 <= bytes.len() {
                let old = u16::from_le_bytes([bytes[off], bytes[off + 1]]);
                let new = if n & 1 == 1 {
                    (old & 0x000F) | ((val as u16) << 4)
                } else {
                    (old & 0xF000) | (val as u16 & 0x0FFF)
                };
                bytes[off..off + 2].copy_from_slice(&new.to_le_bytes());
            }
        }
    }
}

/// A byte of an interesting kind.
fn edge_byte(rng: &mut Rng, old: u8) -> u8 {
    match rng.below(6) {
        0 => rng.byte(),
        1 => old ^ (1 << rng.below(8)),
        2 => 0,
        3 => 0xFF,
        4 => old.wrapping_add(1),
        _ => old.wrapping_sub(1),
    }
}

fn damage_bytes(t: &Template, bytes: &mut [u8], rng: &mut Rng) {
    for _ in 0..=rng.below(8) {
        let off = match rng.below(4) {
            0 => rng.below(512),
            1 => t.fat_off + rng.below(t.fat_bytes.min(bytes.len() as u64 - t.fat_off)),
            2 => t.slots[rng.below(t.slots.len() as u64) as usize] + rng.below(32),
            _ => rng.below(bytes.len() as u64),
        } as usize;
        if off < bytes.len() {
            bytes[off] = edge_byte(rng, bytes[off]);
        }
    }
}

fn random_slot(t: &Template, rng: &mut Rng) -> [u8; 32] {
    let mut e = [0u8; 32];
    let cluster = |rng: &mut Rng| -> u32 {
        match rng.below(7) {
            0 => 0,
            1 => 1,
            2 => 2 + rng.below(u64::from(t.used)) as u32,
            3 => rng.below(70000) as u32,
            4 => 0x0FFF_FFFF,
            5 => u32::MAX,
            _ => rng.next() as u32,
        }
    };
    match rng.below(4) {
        0 => {
            for b in &mut e {
                *b = rng.byte();
            }
        }
        1 => {
            // a long-name part with a random order byte, checksum and text
            for b in &mut e {
                *b = rng.byte();
            }
            e[0] = rng.pick(&[
                1, 2, 3, 0x41, 0x42, 0x43, 0x40, 0x80, 0xE5, 0x00, 0x0D, 0x14,
            ]);
            e[11] = 0x0F;
            e[12] = rng.pick(&[0, 0, 0, 1]);
            e[26] = 0;
            e[27] = 0;
        }
        _ => {
            for b in &mut e[..11] {
                *b = rng.pick(&[
                    b' ', b'A', b'Z', b'a', 0xE5, 0x05, 0x00, b'.', 0x7F, 0xFF, 0x20,
                ]);
            }
            e[0] = rng.pick(&[b'A', b'.', 0xE5, 0x05, 0x00, b'a', 0xFF]);
            e[11] = rng.pick(&[
                0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x18, 0x20, 0x28, 0x30, 0x0F, 0x3F, 0xFF,
            ]);
            e[12] = rng.byte();
            e[13] = rng.byte();
            for b in &mut e[14..20] {
                *b = rng.byte();
            }
            let c = cluster(rng);
            e[20..22].copy_from_slice(&((c >> 16) as u16).to_le_bytes());
            e[26..28].copy_from_slice(&(c as u16).to_le_bytes());
            let size = match rng.below(5) {
                0 => 0,
                1 => u32::MAX,
                2 => 1 << rng.below(32),
                3 => rng.below(5000) as u32,
                _ => rng.next() as u32,
            };
            e[28..32].copy_from_slice(&size.to_le_bytes());
            if rng.chance(1, 2) {
                // date and time words, some invalid
                let t = rng.next();
                e[22..26].copy_from_slice(&(t as u32).to_le_bytes());
            }
        }
    }
    e
}

fn damage_entries(t: &Template, bytes: &mut [u8], rng: &mut Rng) {
    for _ in 0..=rng.below(6) {
        let at = t.slots[rng.below(t.slots.len() as u64) as usize] as usize;
        let e = random_slot(t, rng);
        if at + 32 <= bytes.len() {
            bytes[at..at + 32].copy_from_slice(&e);
        }
    }
}

/// Fill the root with directory entries that all name the same many-entry directory, so that a walk
/// meets its entries again and again (the entry budget and the cycle check are what stop it).
fn crosslink(t: &Template, bytes: &mut [u8], rng: &mut Rng) {
    for (i, at) in t.root_slots.iter().enumerate() {
        let mut e = [0u8; 32];
        e[..11].copy_from_slice(&short_alias(900 + i, *b"   "));
        e[11] = 0x10;
        let c = if rng.chance(1, 8) {
            2 + rng.below(u64::from(t.used)) as u32
        } else {
            t.big
        };
        e[20..22].copy_from_slice(&((c >> 16) as u16).to_le_bytes());
        e[26..28].copy_from_slice(&(c as u16).to_le_bytes());
        let at = *at as usize;
        if at + 32 <= bytes.len() {
            bytes[at..at + 32].copy_from_slice(&e);
        }
    }
}

/// (offset, width) of every boot-sector field the geometry depends on, and the signature words.
const BPB_FIELDS: [(usize, usize); 22] = [
    (11, 2),
    (13, 1),
    (14, 2),
    (16, 1),
    (17, 2),
    (19, 2),
    (21, 1),
    (22, 2),
    (24, 2),
    (26, 2),
    (28, 4),
    (32, 4),
    (36, 4),
    (40, 2),
    (42, 2),
    (44, 4),
    (48, 2),
    (50, 2),
    (38, 1),
    (66, 1),
    (510, 2),
    (0, 2),
];

fn damage_bpb(bytes: &mut [u8], rng: &mut Rng) {
    for _ in 0..=rng.below(3) {
        let (off, width) = rng.pick(&BPB_FIELDS);
        let max = if width == 4 {
            u64::from(u32::MAX)
        } else {
            (1u64 << (8 * width)) - 1
        };
        let old = bytes.get(off..off + width).map_or(0, |s| {
            s.iter().rev().fold(0u64, |a, b| (a << 8) | u64::from(*b))
        });
        let v = match rng.below(9) {
            0 => 0,
            1 => 1,
            2 => 1 << rng.below(8 * width as u64),
            3 => max,
            4 => max - 1,
            5 => max / 2,
            6 => old.wrapping_add(1) & max,
            7 => old.wrapping_sub(1) & max,
            _ => rng.next() & max,
        };
        put_le(bytes, off, width, v);
    }
}

fn damage_fat(t: &Template, bytes: &mut [u8], rng: &mut Rng) {
    let eoc = match t.k {
        K::F12 => 0x0FFF,
        K::F16 => 0xFFFF,
        K::F32 => 0x0FFF_FFFF,
    };
    for _ in 0..=rng.below(6) {
        let n = if rng.chance(3, 4) {
            rng.below(u64::from(t.used) + 4) as u32
        } else {
            rng.below(u64::from(t.fat_entries)) as u32
        };
        let val = match rng.below(8) {
            0 => 0,
            1 => eoc,
            2 => eoc - 8,
            3 => n,
            4 => n.wrapping_add(1) & eoc,
            5 => n.saturating_sub(1),
            6 => rng.below(u64::from(t.used) + 4) as u32 & eoc,
            _ => rng.next() as u32 & eoc,
        };
        set_entry(bytes, t.k, t.fat_off, n, val);
        if rng.chance(1, 2) {
            set_entry(bytes, t.k, t.fat_off + t.fat_bytes, n, val);
        }
    }
}

// ---------------------------------------------------------------- the work ceiling

/// The most source reads one iteration of [`exercise`] may make on a volume of geometry `g`.
///
/// Derivation (a read is one `read_at` call):
///
/// * open and `fsinfo`: a boot sector, its backup, `FSInfo` and its signature words, at most 16.
/// * `slots`: the directory slots the volume can hold, `(cluster_count * cluster_bytes + root_dir_bytes) / 32`.
///   `walk_with_budget` stops with `Corrupt` once directories have read more slots than that
///   (`fat.dir.walk`), and each slot read is one read; reading a chain's next cluster is one FAT read, at
///   most one per 16 slots (a cluster holds at least 16), so the walk makes at most `2 * slots + BUDGET + 64`
///   reads (`BUDGET` more for the first read of each directory started).
/// * per file entry visited (at most `BUDGET`): `file_report` walks the chain, at most `cluster_count + 2`
///   reads (the walk yields no more than `cluster_count` clusters and each costs one FAT read);
///   `read_file` of 700 bytes touches at most `700 / cluster_bytes + 2` clusters, each a FAT read and a
///   data read, so at most 8.
/// * kept entries (at most `KEEP`): a `FileReader` reads at most 4096 bytes in 300-byte steps, then seeks
///   back once and reads again: each step is at most one chain restart (`cluster_count + 2` reads in the
///   worst case of a seek back over a long chain) plus data reads, so `2 * (cluster_count + 2 + 32)` per entry.
/// * `resolve`: three paths of at most two components, so at most six lookups; a lookup reads one directory:
///   at most `min(65537, slots)` slot reads and `cluster_count + 2` chain reads.
fn ceiling(g: &Geometry) -> u64 {
    let cc = u64::from(g.cluster_count);
    let slots = (cc * g.cluster_bytes() + g.root_dir_bytes) / 32;
    let walk = 2 * slots + BUDGET + 64;
    let per_file = cc + 2 + 8;
    let readers = KEEP as u64 * 2 * (cc + 2 + 32);
    let lookups = 6 * (slots.min(65_537) + cc + 2);
    16 + walk + BUDGET * per_file + readers + lookups
}

const BUDGET: u64 = 400;
const KEEP: usize = 6;

// ---------------------------------------------------------------- one iteration

/// The reads made and the ceiling for them, when the volume opened.
fn exercise(dense: &Dense, rng: &mut Rng) -> Option<(u64, u64)> {
    let src = Counting {
        inner: dense,
        reads: Cell::new(0),
    };
    let vol = Volume::open(&src).ok()?;
    let g = *vol.geometry();
    let volume_bytes = dense.len;
    let _ = vol.fsinfo();
    let _ = vol.fat_media_matches();

    let mut kept: Vec<Entry> = Vec::new();
    let mut seen = 0u64;
    let _ = vol.walk_with_budget(BUDGET, &mut |w| {
        seen += 1;
        assert!(w.depth <= fatkit::dir::MAX_DEPTH, "depth {}", w.depth);
        assert!(w.entry.name().chars().count() <= 255 + 13);
        let _ = w.entry.modified();
        if !w.entry.is_directory() {
            let mut b = [0u8; 700];
            if let Ok(n) = vol.read_file(w.entry, 0, &mut b) {
                assert!(n <= b.len() && n as u64 <= u64::from(w.entry.size()));
                assert!(n as u64 <= volume_bytes);
            }
            if let Ok(r) = vol.file_report(w.entry) {
                assert!(r.chain_clusters <= g.cluster_count);
                assert_eq!(
                    r.chain_bytes,
                    u64::from(r.chain_clusters) * g.cluster_bytes()
                );
                assert!(r.chain_bytes <= volume_bytes);
            }
            if kept.len() < KEEP && rng.chance(1, 3) {
                kept.push(w.entry.clone());
            }
        }
        Ok(())
    });
    assert!(seen <= BUDGET, "{seen} entries over a budget of {BUDGET}");

    for e in &kept {
        let Ok(mut r) = vol.file_reader(e) else {
            continue;
        };
        let mut buf = [0u8; 300];
        let size = u64::from(e.size());
        let mut start = 0;
        for pass in 0..2 {
            let mut done = 0u64;
            while done < 4096 {
                match r.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        assert!(n <= buf.len());
                        done += n as u64;
                    }
                }
            }
            // Bytes come from the file's own range: never more than the size field leaves after `start`.
            assert!(
                done <= size.saturating_sub(start),
                "{done} bytes of {size} from {start}"
            );
            assert!(r.position() == start + done || done == 0);
            if pass == 0 {
                start = rng.below(size + 2);
                r.seek(start);
            }
        }
    }

    for path in [
        "inner/f010~1.txt",
        "big/f044~1.txt",
        "a rather long file name.txt",
        "../x",
    ] {
        if let Ok(Some(e)) = vol.resolve(path) {
            assert!(e.name().chars().count() <= 255 + 13);
        }
    }

    let reads = src.reads.get();
    let limit = ceiling(&g);
    assert!(reads <= limit, "{reads} reads, ceiling {limit}");
    Some((reads, limit))
}

/// Prints how to replay an iteration if it panics.
struct Guard {
    iteration: u64,
    seed: u64,
    strategy: u64,
}

impl Drop for Guard {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!(
                "fuzz failure: iteration {} (strategy {}), replay with FATKIT_FUZZ_SEED={} FATKIT_FUZZ_ONLY={}",
                self.iteration, self.strategy, self.seed, self.iteration
            );
        }
    }
}

fn env_u64(name: &str) -> Option<u64> {
    let v = std::env::var(name).ok()?;
    let v = v.trim();
    match v.strip_prefix("0x") {
        Some(h) => u64::from_str_radix(h, 16).ok(),
        None => v.parse().ok(),
    }
}

/// One iteration; returns whether the damaged volume opened.
fn iteration(templates: &[Template], seed: u64, i: u64) -> Option<(u64, u64)> {
    let mut rng = Rng::new(seed ^ i.wrapping_mul(0xD6E8_FEB8_6659_FD93));
    let t = &templates[rng.below(templates.len() as u64) as usize];
    let strategy = rng.below(7);
    let _guard = Guard {
        iteration: i,
        seed,
        strategy,
    };
    let mut dense = t.dense.clone();
    let mut bytes = std::mem::take(&mut dense.bytes);
    match strategy {
        0 => damage_bytes(t, &mut bytes, &mut rng),
        1 => damage_entries(t, &mut bytes, &mut rng),
        2 => damage_bpb(&mut bytes, &mut rng),
        3 => damage_fat(t, &mut bytes, &mut rng),
        4 => crosslink(t, &mut bytes, &mut rng),
        _ => {
            damage_bytes(t, &mut bytes, &mut rng);
            damage_entries(t, &mut bytes, &mut rng);
            damage_fat(t, &mut bytes, &mut rng);
            if rng.chance(1, 2) {
                damage_bpb(&mut bytes, &mut rng);
            }
        }
    }
    dense.bytes = bytes;
    if rng.chance(1, 16) {
        // a source shorter than the volume says
        dense.len = rng.below(dense.len + 1);
    }
    exercise(&dense, &mut rng)
}

#[test]
fn fuzz_damaged_volumes_never_panic_and_stay_bounded() {
    let templates = templates();
    // The undamaged volumes open and are read in full, so the ceiling is checked against real work too.
    for t in &templates {
        let mut rng = Rng::new(1);
        assert!(exercise(&t.dense, &mut rng).is_some());
    }
    let seed = env_u64("FATKIT_FUZZ_SEED").unwrap_or(0x00FA_7C17);
    if let Some(only) = env_u64("FATKIT_FUZZ_ONLY") {
        iteration(&templates, seed, only);
        return;
    }
    let iters = env_u64("FATKIT_FUZZ_ITERS").unwrap_or(1500);
    let mut opened = 0u64;
    let mut busiest = (0, 1);
    for i in 0..iters {
        if let Some((reads, limit)) = iteration(&templates, seed, i) {
            opened += 1;
            // the largest share of its ceiling any iteration used
            if u128::from(reads) * u128::from(busiest.1) > u128::from(busiest.0) * u128::from(limit)
            {
                busiest = (reads, limit);
            }
        }
    }
    eprintln!(
        "fuzz: {iters} iterations, {opened} opened, busiest {} reads of a ceiling of {}",
        busiest.0, busiest.1
    );
    // Most damage leaves a volume that still opens, or the run proves little about the walk.
    assert!(
        iters < 100 || opened * 4 >= iters,
        "only {opened} of {iters} damaged volumes opened"
    );
}
