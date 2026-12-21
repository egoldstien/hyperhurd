//! Joliet volumes built from ECMA-119 9.5 (supplementary descriptor, Table 6) and Annex C (escape sequences
//! Table C.1, big-endian UCS-2 identifiers C.4.4, single-byte special identifiers C.4.6), independent of the reader.
#![allow(dead_code, clippy::cast_possible_truncation)]

use super::nm;
use super::{
    README, SECTOR, b16, b32, dir_extent, pad_to_sectors, pattern, pvd, rec, rec_with, sp,
    terminator,
};

/// The escape sequences of Table C.1, without the escape character.
pub const LEVEL_1: [u8; 3] = [0x25, 0x2F, 0x40];
pub const LEVEL_2: [u8; 3] = [0x25, 0x2F, 0x43];
pub const LEVEL_3: [u8; 3] = [0x25, 0x2F, 0x45];

/// A string as big-endian UTF-16 (C.4.4).
pub fn ucs(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_be_bytes).collect()
}

/// A supplementary (`version` 1) or enhanced (2) volume descriptor (9.5, Table 6) with every field distinct
/// enough to be told apart.
pub fn svd(version: u8, flags: u8, escape: &[u8], space: u32, root: &[u8]) -> Vec<u8> {
    let mut d = pvd(space, root);
    d[0] = 2;
    d[6] = version;
    d[7] = flags;
    d[88..120].fill(0);
    d[88..88 + escape.len()].copy_from_slice(escape);
    d[881] = version;
    d
}

pub const BLOCKS: u32 = 26;
pub const BIG_LEN: usize = 3000;
pub const THIRD: &[u8] = b"third";

/// Blocks: system area 0 to 15, PVD 16, SVD 17, terminator 18, ISO root 19, Joliet root 20, Joliet
/// directory `Dir.ext` 21, `README` data 22, big file 23 to 24 (`BIG_LEN` bytes of `pattern`), third file 25.
///
/// ISO tree: `README.TXT;1` (22), `BIG.;1` (23), `RR.;1` (22, Rock Ridge name `dup` when `rr`), `DUP.;1` (25).
/// Joliet tree: `Read Me.txt;1` (22, with a system use field that must be ignored), `Big` (23), `dup` (23),
/// `semi;` and `v;1x` (25, names that only look versioned), directory `Dir.ext` (21) holding `Ünï 😀.txt;1` (25).
pub fn joliet_volume(level: &[u8], rr: bool) -> Vec<u8> {
    let iso_root_rec = rec(19, 2048, 2, &[0]);
    let jol_root_rec = rec(20, 2048, 2, &[0]);
    let dot_su = if rr { sp(0) } else { Vec::new() };
    let rr_name = if rr { nm(0, b"dup") } else { Vec::new() };
    let iso_root = dir_extent(&[
        rec_with(19, 2048, 2, &[0], 0, &dot_su),
        rec(19, 2048, 2, &[1]),
        rec(22, README.len() as u32, 0, b"README.TXT;1"),
        rec(23, BIG_LEN as u32, 0, b"BIG.;1"),
        rec_with(22, README.len() as u32, 0, b"RR.;1", 0, &rr_name),
        rec(25, THIRD.len() as u32, 0, b"DUP.;1"),
    ]);
    let jol_root = dir_extent(&[
        rec(20, 2048, 2, &[0]),
        rec(20, 2048, 2, &[1]),
        rec_with(
            22,
            README.len() as u32,
            0,
            &ucs("Read Me.txt;1"),
            0,
            &nm(0, b"nope"),
        ),
        rec(23, BIG_LEN as u32, 0, &ucs("Big")),
        rec(23, BIG_LEN as u32, 0, &ucs("dup")),
        rec(25, THIRD.len() as u32, 0, &ucs("semi;")),
        rec(25, THIRD.len() as u32, 0, &ucs("v;1x")),
        rec(25, THIRD.len() as u32, 0, &ucs("x;y;1")),
        rec(21, 2048, 2, &ucs("Ver;1")),
        rec(21, 2048, 2, &ucs("Dir.ext")),
    ]);
    let jol_dir = dir_extent(&[
        rec(21, 2048, 2, &[0]),
        rec(20, 2048, 2, &[1]),
        rec(
            25,
            THIRD.len() as u32,
            0,
            &ucs("\u{dc}n\u{ef} \u{1f600}.txt;1"),
        ),
    ]);
    let mut img = vec![0u8; 16 * SECTOR];
    img.extend(pvd(BLOCKS, &iso_root_rec));
    img.extend(svd(1, 0, level, BLOCKS, &jol_root_rec));
    img.extend(terminator());
    img.extend(iso_root);
    img.extend(jol_root);
    img.extend(jol_dir);
    img.extend(pad_to_sectors(README.to_vec()));
    img.extend(pad_to_sectors(pattern(BIG_LEN)));
    img.extend(pad_to_sectors(THIRD.to_vec()));
    assert_eq!(img.len(), BLOCKS as usize * SECTOR);
    img
}

/// A fully specified SVD for the field-by-field test.
pub fn full_svd() -> Vec<u8> {
    let root = rec(20, 2048, 2, &[0]);
    let mut d = svd(1, 1, &LEVEL_3, BLOCKS, &root);
    d[8..40].copy_from_slice(&[b' '; 32]);
    d[8..12].copy_from_slice(b"SYST");
    d[120..124].copy_from_slice(&b16(3));
    d[124..128].copy_from_slice(&b16(2));
    d[128..132].copy_from_slice(&b16(1024));
    d[132..140].copy_from_slice(&b32(0x0102_0304));
    d[140..144].copy_from_slice(&0x11u32.to_le_bytes());
    d[144..148].copy_from_slice(&0x12u32.to_le_bytes());
    d[148..152].copy_from_slice(&0x13u32.to_be_bytes());
    d[152..156].copy_from_slice(&0x14u32.to_be_bytes());
    d
}
