//! A volume builder written from ECMA-119 clauses 8, 9.4 and 10.1, independent of the reader.
#![allow(dead_code, clippy::cast_possible_truncation)]

pub const SECTOR: usize = 2048;

pub fn b16(v: u16) -> [u8; 4] {
    let (l, b) = (v.to_le_bytes(), v.to_be_bytes());
    [l[0], l[1], b[0], b[1]]
}

pub fn b32(v: u32) -> [u8; 8] {
    let (l, b) = (v.to_le_bytes(), v.to_be_bytes());
    [l[0], l[1], l[2], l[3], b[0], b[1], b[2], b[3]]
}

/// One directory record (10.1.1, Table 8).
pub fn rec(extent: u32, len: u32, flags: u8, id: &[u8]) -> Vec<u8> {
    rec_with(extent, len, flags, id, 0, &[])
}

pub fn rec_with(extent: u32, len: u32, flags: u8, id: &[u8], ear: u8, su: &[u8]) -> Vec<u8> {
    let pad = usize::from(id.len() % 2 == 0);
    let mut total = 33 + id.len() + pad + su.len();
    let su_pad = total % 2;
    total += su_pad;
    let mut r = vec![0u8; total];
    r[0] = total as u8;
    r[1] = ear;
    r[2..10].copy_from_slice(&b32(extent));
    r[10..18].copy_from_slice(&b32(len));
    r[18..25].copy_from_slice(&[126, 12, 5, 1, 2, 3, 0]);
    r[25] = flags;
    r[28..32].copy_from_slice(&b16(1));
    r[32] = id.len() as u8;
    r[33..33 + id.len()].copy_from_slice(id);
    let s = 33 + id.len() + pad;
    r[s..s + su.len()].copy_from_slice(su);
    r
}

/// Lay records into 2 048-byte sectors; a record that does not fit starts the next sector (7.8.1.2).
pub fn dir_extent(records: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for r in records {
        let used = out.len() % SECTOR;
        if used + r.len() > SECTOR {
            out.resize(out.len() + SECTOR - used, 0);
        }
        out.extend_from_slice(r);
    }
    out.resize(out.len().div_ceil(SECTOR).max(1) * SECTOR, 0);
    out
}

pub fn pvd(space: u32, root: &[u8]) -> Vec<u8> {
    let mut d = vec![0u8; SECTOR];
    d[0] = 1;
    d[1..6].copy_from_slice(b"CD001");
    d[6] = 1;
    d[8..40].copy_from_slice(&[b' '; 32]);
    d[8..13].copy_from_slice(b"LINUX");
    d[40..72].copy_from_slice(&[b' '; 32]);
    d[40..48].copy_from_slice(b"ISOKIT_T");
    d[80..88].copy_from_slice(&b32(space));
    d[120..124].copy_from_slice(&b16(1));
    d[124..128].copy_from_slice(&b16(1));
    d[128..132].copy_from_slice(&b16(2048));
    d[132..140].copy_from_slice(&b32(10));
    d[140..144].copy_from_slice(&21u32.to_le_bytes());
    d[148..152].copy_from_slice(&22u32.to_be_bytes());
    d[156..190].copy_from_slice(root);
    d[881] = 1;
    d
}

pub fn terminator() -> Vec<u8> {
    let mut d = vec![0u8; SECTOR];
    d[0] = 255;
    d[1..6].copy_from_slice(b"CD001");
    d[6] = 1;
    d
}

pub fn pattern(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i % 251) as u8).collect()
}

pub fn pad_to_sectors(mut v: Vec<u8>) -> Vec<u8> {
    v.resize(v.len().div_ceil(SECTOR) * SECTOR, 0);
    v
}

pub const README: &[u8] = b"hello\n";
pub const KERNEL_LEN: usize = 5000;

/// The test volume: 16 system sectors, PVD (16), terminator (17), root (18), `BOOT` (19), `README.TXT;1`
/// (20), `BOOT/VMLINUZ.;1` (21 to 23, 5 000 bytes of `pattern`). 24 blocks.
pub fn volume() -> Vec<u8> {
    let root_rec = rec(18, 2048, 2, &[0]);
    let root = dir_extent(&[
        rec(18, 2048, 2, &[0]),
        rec(18, 2048, 2, &[1]),
        rec(19, 2048, 2, b"BOOT"),
        rec(20, README.len() as u32, 0, b"README.TXT;1"),
    ]);
    let boot = dir_extent(&[
        rec(19, 2048, 2, &[0]),
        rec(18, 2048, 2, &[1]),
        rec(21, KERNEL_LEN as u32, 0, b"VMLINUZ.;1"),
    ]);
    let mut img = vec![0u8; 16 * SECTOR];
    img.extend(pvd(24, &root_rec));
    img.extend(terminator());
    img.extend(root);
    img.extend(boot);
    img.extend(pad_to_sectors(README.to_vec()));
    img.extend(pad_to_sectors(pattern(KERNEL_LEN)));
    assert_eq!(img.len(), 24 * SECTOR);
    img
}

/// One system use entry (SUSP 4.1).
pub fn sue(signature: [u8; 2], data: &[u8]) -> Vec<u8> {
    let mut e = vec![signature[0], signature[1], (data.len() + 4) as u8, 1];
    e.extend_from_slice(data);
    e
}

/// The `SP` indicator (SUSP 5.3).
pub fn sp(skip: u8) -> Vec<u8> {
    sue(*b"SP", &[0xBE, 0xEF, skip])
}

/// A `CE` entry (SUSP 5.1).
pub fn ce(block: u32, offset: u32, len: u32) -> Vec<u8> {
    let mut d = b32(block).to_vec();
    d.extend_from_slice(&b32(offset));
    d.extend_from_slice(&b32(len));
    sue(*b"CE", &d)
}

/// An `NM` entry (RRIP 4.1.4).
pub fn nm(flags: u8, content: &[u8]) -> Vec<u8> {
    let mut d = vec![flags];
    d.extend_from_slice(content);
    sue(*b"NM", &d)
}

/// A file in three sections over the kernel blocks: all of block 22, 100 bytes of block 21, then 904
/// bytes of block 23, reached through an extended attribute record of one block from extent 22. Returns the
/// image and the file's bytes. `su` is the system use field of each of the three records.
pub fn multi_volume(su: [&[u8]; 3]) -> (Vec<u8>, Vec<u8>) {
    let img = volume();
    let at = |block: usize, len: usize| img[block * SECTOR..block * SECTOR + len].to_vec();
    let want = [at(22, SECTOR), at(21, 100), at(23, 904)].concat();
    let root = dir_extent(&[
        rec(18, 2048, 2, &[0]),
        rec(18, 2048, 2, &[1]),
        rec_with(22, 2048, 0x80, b"BIG.;1", 0, su[0]),
        rec_with(21, 100, 0x80, b"BIG.;1", 0, su[1]),
        rec_with(22, 904, 0, b"BIG.;1", 1, su[2]),
        rec(20, README.len() as u32, 0, b"README.TXT;1"),
    ]);
    let mut out = img.clone();
    out[18 * SECTOR..19 * SECTOR].copy_from_slice(&root);
    (out, want)
}

/// [`volume`] with SUSP: the root `.` record has `SP` with the given skip, and the root directory holds
/// `files` (identifier, system use field), each naming the `README` data at block 20. Block 23 is the
/// last kernel block; `area` overwrites it, for continuation areas.
pub fn susp_volume(skip: u8, files: &[(&[u8], Vec<u8>)], area: &[u8]) -> Vec<u8> {
    let mut records = vec![
        rec_with(18, 2048, 2, &[0], 0, &sp(skip)),
        rec(18, 2048, 2, &[1]),
        rec(19, 2048, 2, b"BOOT"),
    ];
    for (id, su) in files {
        records.push(rec_with(20, README.len() as u32, 0, id, 0, su));
    }
    let mut img = volume();
    let root = dir_extent(&records);
    assert_eq!(root.len(), SECTOR);
    img[18 * SECTOR..19 * SECTOR].copy_from_slice(&root);
    img[23 * SECTOR..23 * SECTOR + area.len()].copy_from_slice(area);
    img
}

pub mod joliet;

/// One path table record (ECMA-119 10.4.1, Table 11): numbers least significant byte first, or most
/// significant first for a type M table (7.9.3), and the padding byte after an odd identifier (10.4.7).
pub fn path_record(big_endian: bool, ear: u8, extent: u32, parent: u16, id: &[u8]) -> Vec<u8> {
    let mut r = vec![id.len() as u8, ear];
    if big_endian {
        r.extend_from_slice(&extent.to_be_bytes());
        r.extend_from_slice(&parent.to_be_bytes());
    } else {
        r.extend_from_slice(&extent.to_le_bytes());
        r.extend_from_slice(&parent.to_le_bytes());
    }
    r.extend_from_slice(id);
    if id.len() % 2 == 1 {
        r.push(0);
    }
    r
}

/// A volume with a directory tree and path tables, built from 7.9, 9.4 and 10.4.
pub struct TreeVolume {
    pub img: Vec<u8>,
    /// Byte offsets of the type L, type M, optional type L and optional type M tables.
    pub tables: [usize; 4],
    /// The size of each table in bytes.
    pub size: usize,
}

/// Byte offset of record `n` (from 1) of the table at `at`.
pub fn path_record_at(img: &[u8], at: usize, n: usize) -> usize {
    let mut pos = at;
    for _ in 1..n {
        let len = usize::from(img[pos]);
        pos += 8 + len + len % 2;
    }
    pos
}

/// `dirs` lists the directories as (identifier, index of the parent); entry 0 is the root. Directory `i`
/// is one sector at block `18 + i`. The path tables list the directories in `order` (indexes into
/// `dirs`; the first must be the root) and a record's parent number is the position of its parent in
/// `order`. Four tables follow the directories, one block each: L, M, optional L, optional M; the
/// optional ones are named by the descriptor only when `optional`.
pub fn tree_volume(dirs: &[(&[u8], usize)], order: &[usize], optional: bool) -> TreeVolume {
    let n = dirs.len();
    let mut sectors = Vec::new();
    for i in 0..n {
        let parent = dirs[i].1;
        let mut records = vec![
            rec(18 + i as u32, 2048, 2, &[0]),
            rec(18 + parent as u32, 2048, 2, &[1]),
        ];
        for (j, d) in dirs.iter().enumerate().skip(1) {
            if d.1 == i {
                records.push(rec(18 + j as u32, 2048, 2, d.0));
            }
        }
        sectors.extend(dir_extent(&records));
    }
    let table = |big: bool| {
        let mut t = Vec::new();
        for &i in order {
            let parent = order.iter().position(|&p| p == dirs[i].1).unwrap() + 1;
            let id: &[u8] = if i == 0 { &[0] } else { dirs[i].0 };
            t.extend(path_record(big, 0, 18 + i as u32, parent as u16, id));
        }
        t
    };
    let (l, m) = (table(false), table(true));
    let space = 22 + n as u32;
    let mut d = pvd(space, &rec(18, 2048, 2, &[0]));
    d[132..140].copy_from_slice(&b32(l.len() as u32));
    d[140..144].copy_from_slice(&(18 + n as u32).to_le_bytes());
    d[148..152].copy_from_slice(&(19 + n as u32).to_be_bytes());
    if optional {
        d[144..148].copy_from_slice(&(20 + n as u32).to_le_bytes());
        d[152..156].copy_from_slice(&(21 + n as u32).to_be_bytes());
    }
    let mut img = vec![0u8; 16 * SECTOR];
    img.extend(d);
    img.extend(terminator());
    img.extend(sectors);
    let mut tables = [0; 4];
    for (k, t) in [&l, &m, &l, &m].into_iter().enumerate() {
        tables[k] = img.len();
        img.extend(pad_to_sectors(t.clone()));
    }
    assert_eq!(img.len(), space as usize * SECTOR);
    TreeVolume {
        img,
        tables,
        size: l.len(),
    }
}

/// The tree used by the path table tests: the root, `A` and `AB` below it, and a `CCC` below each of those.
pub const TREE: [(&[u8], usize); 5] = [(b"", 0), (b"A", 0), (b"AB", 0), (b"CCC", 1), (b"CCC", 2)];
