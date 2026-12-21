//! The `pt.read` row of `ROADMAP.md`: path tables (ECMA-119 7.9, 10.4) and their check against the tree.
#![allow(clippy::cast_possible_truncation)]

mod common;

use common::{SECTOR, TREE, b32, path_record, path_record_at, tree_volume};
use isokit::{
    ByteSource, Error, Iso, MAX_PATH_RECORDS, MAX_PATH_TABLE_BYTES, MAX_TREE_BYTES, PathMismatch,
    PathMismatchKind as K, PathRecord, PathTableOccurrence as T,
};

/// An edit of an image that is given the byte offset of each record of the type L table.
type Edit<'a> = dyn Fn(&mut [u8], &dyn Fn(usize) -> usize) + 'a;

const ORDER: [usize; 5] = [0, 1, 2, 3, 4];

fn pm(table: T, record: u16, kind: K) -> PathMismatch {
    PathMismatch {
        table,
        record,
        kind,
    }
}

fn check(img: &[u8]) -> Vec<PathMismatch> {
    Iso::open(img).unwrap().check_path_tables().unwrap()
}

fn record(identifier: &[u8], extent: u32, parent: u16) -> PathRecord {
    PathRecord {
        identifier: identifier.to_vec(),
        extended_attribute_len: 0,
        extent,
        parent,
    }
}

fn expected() -> Vec<PathRecord> {
    vec![
        record(&[0], 18, 1),
        record(b"A", 19, 1),
        record(b"AB", 20, 1),
        record(b"CCC", 21, 2),
        record(b"CCC", 22, 3),
    ]
}

#[test]
fn pt_read_records_in_both_byte_orders() {
    let v = tree_volume(&TREE, &ORDER, false);
    let iso = Iso::open(&v.img[..]).unwrap();
    // Identifiers of length 1, 2 and 3 cover the padding byte after an odd length (10.4.7).
    assert_eq!(iso.path_table(T::L).unwrap(), Some(expected()));
    assert_eq!(iso.path_table(T::M).unwrap(), Some(expected()));
    // An optional occurrence recorded as 0 is not there (9.4.16, 9.4.18).
    assert_eq!(iso.path_table(T::LOptional).unwrap(), None);
    assert_eq!(iso.path_table(T::MOptional).unwrap(), None);
}

#[test]
fn pt_read_numbers_follow_the_type_of_the_table() {
    let mut v = tree_volume(&TREE, &ORDER, false);
    let [l, m, ..] = v.tables;
    // Record 2: extent 0x01020304, parent 0x0506, extended attribute length 3.
    let (rl, rm) = (path_record_at(&v.img, l, 2), path_record_at(&v.img, m, 2));
    v.img[rl + 1] = 3;
    v.img[rl + 2..rl + 8].copy_from_slice(&[4, 3, 2, 1, 6, 5]);
    v.img[rm + 1] = 3;
    v.img[rm + 2..rm + 8].copy_from_slice(&[1, 2, 3, 4, 5, 6]);
    let iso = Iso::open(&v.img[..]).unwrap();
    let want = PathRecord {
        identifier: b"A".to_vec(),
        extended_attribute_len: 3,
        extent: 0x0102_0304,
        parent: 0x0506,
    };
    assert_eq!(iso.path_table(T::L).unwrap().unwrap()[1], want);
    assert_eq!(iso.path_table(T::M).unwrap().unwrap()[1], want);
    // Neighbours are unaffected: the walk steps over the padding byte exactly.
    assert_eq!(iso.path_table(T::L).unwrap().unwrap()[2], expected()[2]);
    assert_eq!(iso.path_table(T::L).unwrap().unwrap()[4], expected()[4]);
}

#[test]
fn pt_check_agrees_on_a_correct_volume() {
    assert_eq!(check(&tree_volume(&TREE, &ORDER, false).img), []);
    assert_eq!(check(&tree_volume(&TREE, &ORDER, true).img), []);
    // A tree with only the root.
    assert_eq!(check(&tree_volume(&[(b"", 0)], &[0], false).img), []);
}

/// Change the type L table of a correct volume and return what the check reports.
fn edit_l(edit: impl Fn(&mut [u8], &dyn Fn(usize) -> usize)) -> Vec<PathMismatch> {
    let mut v = tree_volume(&TREE, &ORDER, false);
    let img = v.img.clone();
    let at = |n: usize| path_record_at(&img, v.tables[0], n);
    edit(&mut v.img, &at);
    check(&v.img)
}

#[test]
fn pt_check_reports_a_wrong_parent_number() {
    // Record 4 (`A/CCC`) says its parent is record 3.
    let got = edit_l(|img, at| img[at(4) + 6] = 3);
    assert_eq!(
        got,
        [
            pm(T::L, 4, K::Parent),
            // Now records 4 and 5 have the same level, parent and identifier.
            pm(T::L, 5, K::Order),
            pm(T::M, 4, K::NotIdentical),
        ]
    );
    // The root's parent is itself, record 1.
    let got = edit_l(|img, at| img[at(1) + 6] = 2);
    assert_eq!(got, [pm(T::L, 1, K::Parent), pm(T::M, 1, K::NotIdentical)]);
    // A parent that is not an earlier record has no level, so the order is not judged around it.
    let got = edit_l(|img, at| img[at(2) + 6] = 4);
    assert_eq!(got, [pm(T::L, 2, K::Parent), pm(T::M, 2, K::NotIdentical)]);
    // A record that names itself as its parent has no earlier parent either, and is not a crash.
    let got = edit_l(|img, at| img[at(3) + 6] = 3);
    assert_eq!(got.first(), Some(&pm(T::L, 3, K::Parent)));
    // Parent 0 and a parent past the table name no record.
    let got = edit_l(|img, at| img[at(3) + 6] = 0);
    assert_eq!(got.first(), Some(&pm(T::L, 3, K::Parent)));
    let got = edit_l(|img, at| img[at(3) + 6..at(3) + 8].copy_from_slice(&[9, 9]));
    assert_eq!(got.first(), Some(&pm(T::L, 3, K::Parent)));
}

#[test]
fn pt_check_reports_a_wrong_identifier_or_extended_attribute_length() {
    let got = edit_l(|img, at| img[at(2) + 8] = b'0');
    assert_eq!(
        got,
        [pm(T::L, 2, K::Identifier), pm(T::M, 2, K::NotIdentical)]
    );
    let got = edit_l(|img, at| img[at(1) + 8] = 1);
    assert_eq!(
        got,
        [pm(T::L, 1, K::Identifier), pm(T::M, 1, K::NotIdentical)]
    );
    let got = edit_l(|img, at| img[at(3) + 1] = 1);
    assert_eq!(
        got,
        [
            pm(T::L, 3, K::ExtendedAttributeLen),
            pm(T::M, 3, K::NotIdentical)
        ]
    );
}

#[test]
fn pt_check_reports_extents_the_tree_does_not_have() {
    // Record 4 names block 40, which is no directory; block 21 has no record.
    let got = edit_l(|img, at| img[at(4) + 2] = 40);
    assert_eq!(
        got,
        [
            pm(T::L, 4, K::NotInTree),
            pm(T::L, 0, K::MissingFromTable { extent: 21 }),
            pm(T::M, 4, K::NotIdentical),
        ]
    );
    // Record 5 names the extent of record 4.
    let got = edit_l(|img, at| img[at(5) + 2] = 21);
    assert_eq!(
        got,
        [
            pm(T::L, 5, K::DuplicateExtent),
            pm(T::L, 0, K::MissingFromTable { extent: 22 }),
            pm(T::M, 5, K::NotIdentical),
        ]
    );
}

#[test]
fn pt_check_reports_a_table_that_lacks_a_directory() {
    // Both tables stop before `AB/CCC`.
    let v = tree_volume(&TREE, &[0, 1, 2, 3], false);
    let count = K::Count { table: 4, tree: 5 };
    let missing = K::MissingFromTable { extent: 22 };
    assert_eq!(
        check(&v.img),
        [
            pm(T::L, 0, count),
            pm(T::L, 0, missing),
            pm(T::M, 0, count),
            pm(T::M, 0, missing),
        ]
    );
    // And a table with the root alone against a bigger tree.
    let v = tree_volume(&TREE, &[0], false);
    assert!(matches!(
        check(&v.img)[0],
        PathMismatch {
            kind: K::Count { table: 1, tree: 5 },
            ..
        }
    ));
}

#[test]
fn pt_check_reports_records_out_of_order() {
    // 7.9.2: by level, then by the parent's number, then by identifier. Records 4 and 5 swapped.
    let v = tree_volume(&TREE, &[0, 1, 2, 4, 3], false);
    assert_eq!(
        check(&v.img),
        [pm(T::L, 5, K::Order), pm(T::M, 5, K::Order)]
    );
    // A deeper directory before a shallower one.
    let v = tree_volume(&TREE, &[0, 1, 3, 2, 4], false);
    assert_eq!(
        check(&v.img),
        [pm(T::L, 4, K::Order), pm(T::M, 4, K::Order)]
    );
    // Identifiers: `A` before `AB`, with `A` padded by a space (20); `AB` first is wrong.
    let v = tree_volume(&TREE, &[0, 2, 1, 3, 4], false);
    let got = check(&v.img);
    assert!(got.contains(&pm(T::L, 3, K::Order)), "{got:?}");
}

#[test]
fn pt_check_pads_the_shorter_identifier_with_a_space() {
    // `A` is `A` + (20), which sorts after `A` + (1F): the longer name comes first.
    let dirs: [(&[u8], usize); 3] = [(b"", 0), (b"A", 0), (b"A\x1f", 0)];
    assert_eq!(check(&tree_volume(&dirs, &[0, 2, 1], false).img), []);
    let got = check(&tree_volume(&dirs, &[0, 1, 2], false).img);
    assert_eq!(
        got,
        [pm(T::L, 3, K::Order), pm(T::M, 3, K::Order)],
        "{got:?}"
    );
    // The same names the other way round: `A` + (20) sorts before `A!` (21).
    let dirs: [(&[u8], usize); 3] = [(b"", 0), (b"A", 0), (b"A!", 0)];
    assert_eq!(check(&tree_volume(&dirs, &[0, 1, 2], false).img), []);
    assert_eq!(check(&tree_volume(&dirs, &[0, 2, 1], false).img).len(), 2);
}

#[test]
fn pt_check_compares_the_type_m_table_and_the_optional_occurrences() {
    let mut v = tree_volume(&TREE, &ORDER, true);
    let iso = Iso::open(&v.img[..]).unwrap();
    assert_eq!(iso.path_table(T::LOptional).unwrap(), Some(expected()));
    assert_eq!(iso.path_table(T::MOptional).unwrap(), Some(expected()));
    let [_, m, lo, mo] = v.tables;
    let copy = v.img.clone();
    let at = |t: usize, n: usize| path_record_at(&copy, t, n);
    // The optional L table differs from L at record 3; the optional M table at record 5.
    let (a, b) = (at(lo, 3), at(mo, 5));
    v.img[a + 1] = 2;
    v.img[b + 1] = 2;
    assert_eq!(
        check(&v.img),
        [
            pm(T::LOptional, 3, K::NotIdentical),
            pm(T::MOptional, 5, K::NotIdentical),
        ]
    );
    // The type M table differs from L (and from the tree) at record 2; the optional M copy follows M, so
    // only M is blamed.
    let (a, b) = (at(m, 2), at(mo, 2));
    v.img[a + 1] = 7;
    v.img[b + 1] = 7;
    let (a, b) = (at(lo, 3), at(mo, 5));
    v.img[a + 1] = 0;
    v.img[b + 1] = 0;
    assert_eq!(
        check(&v.img),
        [
            pm(T::M, 2, K::ExtendedAttributeLen),
            pm(T::M, 2, K::NotIdentical),
        ]
    );
}

#[test]
fn pt_read_refuses_a_table_that_is_not_there() {
    let v = tree_volume(&TREE, &ORDER, false);
    let size_at = 16 * SECTOR + 132;
    let with_size = |n: usize| {
        let mut img = v.img.clone();
        img[size_at..size_at + 8].copy_from_slice(&b32(n as u32));
        img
    };
    let read = |img: &[u8]| Iso::open(img).unwrap().path_table(T::L);
    // Over the cap, refused before anything is read.
    let cap = MAX_PATH_TABLE_BYTES as usize;
    assert_eq!(read(&with_size(cap + 1)), Err(Error::TooLarge));
    // At the cap the size is allowed, and the table leaves the volume space.
    assert_eq!(read(&with_size(cap)), Err(Error::OutOfVolume));
    // The L table starts at block 23 of a 27-block volume: its last byte is the last of the volume.
    let room = 4 * SECTOR;
    assert!(read(&with_size(v.size)).is_ok());
    assert_eq!(read(&with_size(room + 1)), Err(Error::OutOfVolume));
    assert_eq!(
        read(&with_size(room)),
        Err(Error::BadRecord("path table record has no identifier"))
    );
}

#[test]
fn pt_read_a_table_the_source_does_not_hold_is_truncated() {
    let v = tree_volume(&TREE, &ORDER, false);
    // The descriptor still says 27 blocks; the source ends inside the L table.
    let cut = &v.img[..v.tables[0] + 20];
    assert_eq!(
        Iso::open(cut).unwrap().path_table(T::L),
        Err(Error::Truncated)
    );
    // A size that claims 16 MiB in a small volume is read a sector at a time and fails at the end of the
    // source, not after a 16 MiB buffer is filled.
    let mut img = v.img.clone();
    img[16 * SECTOR + 80..16 * SECTOR + 88].copy_from_slice(&b32(1 << 20));
    img[16 * SECTOR + 132..16 * SECTOR + 140].copy_from_slice(&b32(MAX_PATH_TABLE_BYTES));
    assert_eq!(
        Iso::open(&img[..]).unwrap().path_table(T::L),
        Err(Error::Truncated)
    );
}

#[test]
fn pt_read_malformed_records_are_errors() {
    let v = tree_volume(&TREE, &ORDER, false);
    let bad = |edit: &Edit| {
        let mut img = v.img.clone();
        let copy = v.img.clone();
        let at = |n: usize| path_record_at(&copy, v.tables[0], n);
        edit(&mut img, &at);
        Iso::open(&img[..]).unwrap().path_table(T::L)
    };
    let size_at = 16 * SECTOR + 132;
    // The table ends in the middle of the last record.
    let r = bad(&|img, _| img[size_at..size_at + 8].copy_from_slice(&b32(v.size as u32 - 1)));
    assert_eq!(
        r,
        Err(Error::BadRecord("path table record runs past the table"))
    );
    // Fewer than the eight fixed bytes are left.
    let r = bad(&|img, _| img[size_at..size_at + 8].copy_from_slice(&b32(v.size as u32 + 7)));
    assert_eq!(
        r,
        Err(Error::BadRecord("path table record runs past the table"))
    );
    // A record of eight bytes and no identifier (`LEN_DI` is 0).
    let r = bad(&|img, _| img[size_at..size_at + 8].copy_from_slice(&b32(v.size as u32 + 8)));
    assert_eq!(
        r,
        Err(Error::BadRecord("path table record has no identifier"))
    );
    let r = bad(&|img, at| img[at(3)] = 0);
    assert_eq!(
        r,
        Err(Error::BadRecord("path table record has no identifier"))
    );
    // An identifier length that runs past the table.
    let r = bad(&|img, at| img[at(5)] = 200);
    assert_eq!(
        r,
        Err(Error::BadRecord("path table record runs past the table"))
    );
}

#[test]
fn pt_read_a_table_holds_at_most_65535_records() {
    // 7 of 8 bytes of every record are fixed, one identifier byte and one padding byte: 10 bytes.
    let table = |n: usize| {
        let mut t = Vec::new();
        for i in 0..n {
            t.extend(path_record(false, 0, 100 + i as u32, 1, b"A"));
        }
        t
    };
    let image = |n: usize| {
        let t = table(n);
        let mut d = common::pvd(1000, &common::rec(18, 2048, 2, &[0]));
        d[132..140].copy_from_slice(&b32(t.len() as u32));
        d[140..144].copy_from_slice(&20u32.to_le_bytes());
        let mut img = vec![0u8; 16 * SECTOR];
        img.extend(d);
        img.extend(common::terminator());
        img.extend(common::dir_extent(&[common::rec(18, 2048, 2, &[0])]));
        img.extend(vec![0u8; SECTOR]);
        img.extend(common::pad_to_sectors(t));
        img.resize(1000 * SECTOR, 0);
        img
    };
    let img = image(MAX_PATH_RECORDS);
    let got = Iso::open(&img[..])
        .unwrap()
        .path_table(T::L)
        .unwrap()
        .unwrap();
    assert_eq!(got.len(), MAX_PATH_RECORDS);
    assert_eq!(got[65534].extent, 100 + 65534);
    let img = image(MAX_PATH_RECORDS + 1);
    assert_eq!(
        Iso::open(&img[..]).unwrap().path_table(T::L),
        Err(Error::TooLarge)
    );
}

#[test]
fn pt_check_a_directory_that_names_the_root_does_not_loop() {
    // The record of `AB` in the root names the root's own block: the walk visits each extent once.
    let mut v = tree_volume(&TREE, &ORDER, false);
    let root = 18 * SECTOR;
    // Records of the root: `.`, `..`, `A`, `AB`; each 34 bytes except `AB`'s 36.
    let ab = root + 34 + 34 + 34;
    assert_eq!(v.img[ab + 32], 2);
    v.img[ab + 2..ab + 10].copy_from_slice(&b32(18));
    let got = check(&v.img);
    assert!(
        got.contains(&pm(T::L, 0, K::Count { table: 5, tree: 3 })),
        "{got:?}"
    );
    assert!(got.contains(&pm(T::L, 3, K::NotInTree)), "{got:?}");
}

/// A source that is mostly zeros: only the listed ranges hold bytes.
struct Sparse {
    len: u64,
    parts: Vec<(u64, Vec<u8>)>,
}

impl ByteSource for Sparse {
    fn len(&self) -> u64 {
        self.len
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), Error> {
        if offset + buf.len() as u64 > self.len {
            return Err(Error::Truncated);
        }
        buf.fill(0);
        for (at, bytes) in &self.parts {
            let (lo, hi) = (
                offset.max(*at),
                (offset + buf.len() as u64).min(*at + bytes.len() as u64),
            );
            if lo < hi {
                buf[(lo - offset) as usize..(hi - offset) as usize]
                    .copy_from_slice(&bytes[(lo - at) as usize..(hi - at) as usize]);
            }
        }
        Ok(())
    }
}

/// A volume whose root names `children` directories of no data, at distinct blocks, and a table of the root.
fn wide(children: usize) -> Sparse {
    let mut records = vec![common::rec(18, 0, 2, &[0]), common::rec(18, 0, 2, &[1])];
    for i in 0..children {
        records.push(common::rec(200_000 + i as u32, 0, 2, b"D"));
    }
    let root = common::dir_extent(&records);
    let space = 200_000 + children as u32 + 4;
    let table = |big| path_record(big, 0, 18, 1, &[0]);
    let mut d = common::pvd(space, &common::rec(18, root.len() as u32, 2, &[0]));
    d[132..140].copy_from_slice(&b32(10));
    d[140..144].copy_from_slice(&150_000u32.to_le_bytes());
    d[148..152].copy_from_slice(&150_001u32.to_be_bytes());
    Sparse {
        len: u64::from(space) * SECTOR as u64,
        parts: vec![
            (16 * SECTOR as u64, d),
            (17 * SECTOR as u64, common::terminator()),
            (18 * SECTOR as u64, root),
            (150_000 * SECTOR as u64, table(false)),
            (150_001 * SECTOR as u64, table(true)),
        ],
    }
}

#[test]
fn pt_check_a_tree_has_at_most_65535_directories() {
    // The root and 65 534 more fit in a table; the root and 65 535 more do not.
    let got = Iso::open(wide(MAX_PATH_RECORDS - 1))
        .unwrap()
        .check_path_tables()
        .unwrap();
    assert_eq!(
        got[0].kind,
        K::Count {
            table: 1,
            tree: MAX_PATH_RECORDS
        }
    );
    assert_eq!(
        Iso::open(wide(MAX_PATH_RECORDS))
            .unwrap()
            .check_path_tables(),
        Err(Error::TooLarge)
    );
}

/// Overlapping directories inside one 17 MiB source: `dirs` of them, 16 MiB each except the last, which
/// is `last` bytes. The root's data is just its six records (204 bytes), so the walk reads
/// `204 + 16 MiB * (dirs - 1) + last` bytes of directories.
fn heavy(dirs: u32, last: u32) -> Vec<u8> {
    let mut records = vec![common::rec(18, 204, 2, &[0]), common::rec(18, 204, 2, &[1])];
    for i in 0..dirs {
        let len = if i + 1 == dirs {
            last
        } else {
            isokit::MAX_DIR_BYTES
        };
        records.push(common::rec(19 + i, len, 2, &[b'A' + i as u8]));
    }
    let table = |big| path_record(big, 0, 18, 1, &[0]);
    let mut d = common::pvd(8704, &common::rec(18, 204, 2, &[0]));
    d[132..140].copy_from_slice(&b32(10));
    d[140..144].copy_from_slice(&8400u32.to_le_bytes());
    d[148..152].copy_from_slice(&8401u32.to_be_bytes());
    let mut img = vec![0u8; 8704 * SECTOR];
    img[16 * SECTOR..17 * SECTOR].copy_from_slice(&d);
    img[17 * SECTOR..18 * SECTOR].copy_from_slice(&common::terminator());
    img[18 * SECTOR..19 * SECTOR].copy_from_slice(&common::dir_extent(&records));
    img[8400 * SECTOR..8400 * SECTOR + 10].copy_from_slice(&table(false));
    img[8401 * SECTOR..8401 * SECTOR + 10].copy_from_slice(&table(true));
    img
}

#[test]
fn pt_check_the_walk_reads_at_most_64_mib_of_directories() {
    let cap = 64 * 1024 * 1024;
    let last = cap - 204 - 3 * isokit::MAX_DIR_BYTES;
    // Exactly 64 MiB in four directories and the root is allowed.
    let got = Iso::open(&heavy(4, last)[..])
        .unwrap()
        .check_path_tables()
        .unwrap();
    assert_eq!(got[0].kind, K::Count { table: 1, tree: 5 });
    // One byte more is not.
    assert_eq!(
        Iso::open(&heavy(4, last + 1)[..])
            .unwrap()
            .check_path_tables(),
        Err(Error::TooLarge)
    );
    assert_eq!(
        Iso::open(&heavy(5, 1000)[..]).unwrap().check_path_tables(),
        Err(Error::TooLarge)
    );
    assert_eq!(MAX_TREE_BYTES, u64::from(cap));
}

#[test]
fn pt_check_the_root_extended_attribute_length_comes_from_its_record() {
    // The root names block 17 with one block of extended attributes, so its data starts at block 18.
    let mut v = tree_volume(&TREE, &ORDER, false);
    v.img[16 * SECTOR + 156 + 1] = 1;
    v.img[16 * SECTOR + 156 + 2..16 * SECTOR + 156 + 10].copy_from_slice(&b32(17));
    let copy = v.img.clone();
    for (table, big) in [(v.tables[0], false), (v.tables[1], true)] {
        let r = path_record_at(&copy, table, 1);
        v.img[r + 1] = 1;
        let extent = if big {
            17u32.to_be_bytes()
        } else {
            17u32.to_le_bytes()
        };
        v.img[r + 2..r + 6].copy_from_slice(&extent);
    }
    assert_eq!(check(&v.img), []);
    // A table that forgets the extended attribute record of the root is reported.
    let r = path_record_at(&copy, v.tables[0], 1);
    v.img[r + 1] = 0;
    assert_eq!(
        check(&v.img),
        [
            pm(T::L, 1, K::ExtendedAttributeLen),
            pm(T::M, 1, K::NotIdentical)
        ]
    );
}

/// Run with `ISOKIT_REAL_ISO=<image> cargo test --test path_table -- --ignored`: the path tables of a
/// real image agree with its directory tree. Nothing is copied into the repository.
#[test]
#[ignore = "pt.read: needs a real image in ISOKIT_REAL_ISO"]
fn pt_read_real_image() {
    let path = std::env::var("ISOKIT_REAL_ISO").expect("set ISOKIT_REAL_ISO");
    let bytes = std::fs::read(path).unwrap();
    let iso = Iso::open(&bytes[..]).unwrap();
    let l = iso.path_table(T::L).unwrap().unwrap();
    assert_eq!(Some(&l), iso.path_table(T::M).unwrap().as_ref());
    assert_eq!(l[0].identifier, [0]);
    assert_eq!(iso.check_path_tables().unwrap(), []);
}
