//! The `vd.supplementary`, `joliet.detect` and `joliet.names` rows of `ROADMAP.md`.
#![allow(clippy::cast_possible_truncation)]

mod common;

use common::joliet::{
    BIG_LEN, LEVEL_1, LEVEL_2, LEVEL_3, THIRD, full_svd, joliet_volume, svd, ucs,
};
use common::{README, SECTOR, pattern, rec, volume};
use isokit::{DescriptorKind, Error, Iso, JolietLevel, NameSpace, decode_joliet_name};

fn put(img: &mut [u8], sector: usize, d: &[u8]) {
    img[sector * SECTOR..sector * SECTOR + d.len()].copy_from_slice(d);
}

/// [`joliet_volume`] with its SVD (sector 17) replaced.
fn with_svd(d: &[u8]) -> Vec<u8> {
    let mut img = joliet_volume(&LEVEL_3, false);
    put(&mut img, 17, d);
    img
}

// ---- vd.supplementary ----

#[test]
fn vd_supplementary() {
    let mut img = joliet_volume(&LEVEL_3, false);
    put(&mut img, 17, &full_svd());
    let iso = Iso::open(&img[..]).unwrap();
    let kinds: Vec<_> = iso.descriptors().iter().map(|d| d.kind).collect();
    assert_eq!(
        kinds,
        [
            DescriptorKind::Primary,
            DescriptorKind::Supplementary,
            DescriptorKind::Terminator
        ]
    );
    let all = iso.supplementary_volumes().unwrap();
    assert_eq!(all.len(), 1);
    let v = &all[0];
    assert_eq!((v.sector, v.version, v.volume_flags), (17, 1, 1));
    assert!(!v.is_enhanced());
    assert_eq!(&v.system_id[..5], b"SYST ");
    assert_eq!(v.volume_space_size, 26);
    assert_eq!(&v.escape_sequences[..4], &[0x25, 0x2F, 0x45, 0]);
    assert_eq!((v.volume_set_size, v.volume_sequence_number), (3, 2));
    assert_eq!(v.logical_block_size, 1024);
    assert_eq!(v.path_table_size, 0x0102_0304);
    assert_eq!((v.path_table_l, v.path_table_l_optional), (0x11, 0x12));
    assert_eq!((v.path_table_m, v.path_table_m_optional), (0x13, 0x14));
    assert_eq!((v.root.extent, v.root.len), (20, 34));
    assert!(v.root.is_directory());
    assert_eq!(v.file_structure_version, 1);
}

#[test]
fn vd_supplementary_enhanced_is_version_2_with_file_structure_version_2() {
    let root = rec(20, 2048, 2, &[0]);
    let img = with_svd(&svd(2, 0, &LEVEL_3, 26, &root));
    let iso = Iso::open(&img[..]).unwrap();
    let v = &iso.supplementary_volumes().unwrap()[0];
    assert!(v.is_enhanced());
    assert_eq!((v.version, v.file_structure_version), (2, 2));
}

#[test]
fn vd_supplementary_without_one_lists_none() {
    let img = volume();
    let iso = Iso::open(&img[..]).unwrap();
    assert_eq!(iso.supplementary_volumes().unwrap().len(), 0);
    assert_eq!(iso.joliet().unwrap(), None);
}

#[test]
fn vd_supplementary_several_are_listed_in_order() {
    // Two SVDs: sectors 17 and 18, the terminator moves to 19.
    let mut img = joliet_volume(&LEVEL_3, false);
    let term = img[18 * SECTOR..19 * SECTOR].to_vec();
    let second = svd(1, 0, &[], 26, &rec(20, 2048, 2, &[0]));
    let mut tail = second;
    tail.extend(term);
    img.splice(18 * SECTOR..19 * SECTOR, tail);
    let iso = Iso::open(&img[..]).unwrap();
    let v = iso.supplementary_volumes().unwrap();
    assert_eq!(v.iter().map(|v| v.sector).collect::<Vec<_>>(), [17, 18]);
    assert_eq!(v[0].joliet_level(), Some(JolietLevel::Level3));
    assert_eq!(v[1].joliet_level(), None);
}

#[test]
fn vd_supplementary_bad_descriptors_are_errors_and_do_not_stop_open() {
    let root = rec(20, 2048, 2, &[0]);
    let good = svd(1, 0, &LEVEL_3, 26, &root);
    let check = |d: Vec<u8>, want: Error| {
        let img = with_svd(&d);
        let iso = Iso::open(&img[..]).unwrap();
        assert_eq!(iso.supplementary_volumes().unwrap_err(), want);
        assert_eq!(iso.joliet().unwrap_err(), want);
    };
    let mut d = good.clone();
    d[6] = 3;
    check(
        d,
        Error::BadDescriptor("supplementary descriptor version is not 1 or 2"),
    );
    let mut d = good.clone();
    d[6] = 0;
    check(
        d,
        Error::BadDescriptor("supplementary descriptor version is not 1 or 2"),
    );
    // The file structure version must follow the descriptor version (9.4.31).
    let mut d = good.clone();
    d[881] = 2;
    check(
        d,
        Error::BadDescriptor("file structure version does not match the descriptor version"),
    );
    let mut d = svd(2, 0, &LEVEL_3, 26, &root);
    d[881] = 1;
    check(
        d,
        Error::BadDescriptor("file structure version does not match the descriptor version"),
    );
    let mut d = good.clone();
    d[128..132].copy_from_slice(&common::b16(4096));
    check(d, Error::BadBlockSize(4096));
    let mut d = good.clone();
    d[129] ^= 1; // little-endian half only
    check(d, Error::BothByteOrder("logical block size"));
    let mut d = good.clone();
    d[84] ^= 1; // big-endian half of the space size
    check(d, Error::BothByteOrder("volume space size"));
    // The root record must be a directory; one that is longer than the field is a record error.
    check(
        svd(1, 0, &LEVEL_3, 26, &rec(20, 2048, 0, &[0])),
        Error::BadDescriptor("root record is not a directory"),
    );
    let mut d = good.clone();
    d[156] = 36;
    check(d, Error::BadRecord("runs past its logical sector"));
}

#[test]
fn vd_supplementary_the_old_empty_descriptor_still_lists_but_does_not_parse() {
    // `vd_scan_lists_boot_and_supplementary_descriptors` puts an all-zero type 2 sector in a set: open is
    // fine, interpreting it is the error.
    let img = with_svd(&{
        let mut z = vec![0u8; SECTOR];
        z[0] = 2;
        z[1..6].copy_from_slice(b"CD001");
        z[6] = 1;
        z
    });
    let iso = Iso::open(&img[..]).unwrap();
    assert!(iso.supplementary_volumes().is_err());
}

// ---- joliet.detect ----

#[test]
fn joliet_detect() {
    for (esc, level) in [
        (LEVEL_1, JolietLevel::Level1),
        (LEVEL_2, JolietLevel::Level2),
        (LEVEL_3, JolietLevel::Level3),
    ] {
        let img = joliet_volume(&esc, false);
        let iso = Iso::open(&img[..]).unwrap();
        let j = iso.joliet().unwrap().unwrap();
        assert_eq!(j.level, level);
        assert_eq!(j.root().extent, 20);
        assert_eq!(j.volume.sector, 17);
        assert_eq!(
            iso.supplementary_volumes().unwrap()[0].joliet_level(),
            Some(level)
        );
        // The primary tree is untouched.
        assert_eq!(iso.root().extent, 19);
    }
}

#[test]
fn joliet_detect_other_escape_sequences_are_not_joliet() {
    let root = rec(20, 2048, 2, &[0]);
    let none: [&[u8]; 7] = [
        &[],                 // all zero: a1 and d1 are the a- and d-characters (9.5.7)
        &[0x25, 0x2F, 0x41], // the byte after the three of Table C.1
        &[0x25, 0x2F, 0x46],
        &[0x25, 0x2E, 0x45],       // second byte differs
        &[0x24, 0x2F, 0x45],       // first byte differs
        &[0x00, 0x25, 0x2F, 0x45], // not the first byte of the field
        &[0x25, 0x2F],             // too short
    ];
    for esc in none {
        let img = with_svd(&svd(1, 0, esc, 26, &root));
        let iso = Iso::open(&img[..]).unwrap();
        assert_eq!(
            iso.supplementary_volumes().unwrap()[0].joliet_level(),
            None,
            "{esc:02x?}"
        );
        assert_eq!(iso.joliet().unwrap(), None);
    }
}

#[test]
fn joliet_detect_each_level_needs_all_three_bytes() {
    let root = rec(20, 2048, 2, &[0]);
    for (second, third) in [(0x2F, 0x00), (0x00, 0x40), (0x00, 0x43), (0x00, 0x45)] {
        let img = with_svd(&svd(1, 0, &[0x25, second, third], 26, &root));
        let iso = Iso::open(&img[..]).unwrap();
        assert_eq!(iso.joliet().unwrap(), None, "{second:02x} {third:02x}");
    }
}

#[test]
fn joliet_detect_an_enhanced_descriptor_is_not_joliet() {
    let root = rec(20, 2048, 2, &[0]);
    let img = with_svd(&svd(2, 0, &LEVEL_3, 26, &root));
    let iso = Iso::open(&img[..]).unwrap();
    assert_eq!(iso.joliet().unwrap(), None);
}

#[test]
fn joliet_detect_does_not_need_the_volume_flags() {
    // C.4.2 calls bit 0 nominally zero; it is reported, not required.
    let root = rec(20, 2048, 2, &[0]);
    let img = with_svd(&svd(1, 1, &LEVEL_2, 26, &root));
    let iso = Iso::open(&img[..]).unwrap();
    let j = iso.joliet().unwrap().unwrap();
    assert_eq!((j.level, j.volume.volume_flags), (JolietLevel::Level2, 1));
}

#[test]
fn joliet_detect_takes_the_first_unicode_descriptor() {
    let mut img = joliet_volume(&LEVEL_1, false);
    let term = img[18 * SECTOR..19 * SECTOR].to_vec();
    let second = svd(1, 0, &LEVEL_3, 26, &rec(20, 2048, 2, &[0]));
    let mut tail = second;
    tail.extend(term);
    img.splice(18 * SECTOR..19 * SECTOR, tail);
    let iso = Iso::open(&img[..]).unwrap();
    let j = iso.joliet().unwrap().unwrap();
    assert_eq!((j.level, j.volume.sector), (JolietLevel::Level1, 17));
}

#[test]
fn joliet_detect_the_volume_space_must_agree_with_the_primary() {
    let root = rec(20, 2048, 2, &[0]);
    let img = with_svd(&svd(1, 0, &LEVEL_3, 25, &root));
    let iso = Iso::open(&img[..]).unwrap();
    assert!(matches!(iso.joliet(), Err(Error::BadDescriptor(_))));
    // A block size that differs, with the same space size.
    let mut d = svd(1, 0, &LEVEL_3, 26, &root);
    d[128..132].copy_from_slice(&common::b16(1024));
    let img = with_svd(&d);
    let iso = Iso::open(&img[..]).unwrap();
    assert!(matches!(iso.joliet(), Err(Error::BadDescriptor(_))));
}

// ---- joliet.names ----

#[test]
fn joliet_names_decode_big_endian_ucs2() {
    assert_eq!(
        decode_joliet_name(&ucs("Read Me.txt;1")).unwrap(),
        "Read Me.txt;1"
    );
    // Not little-endian: (00 41) is 'A', (41 00) is U+4100.
    assert_eq!(decode_joliet_name(&[0x00, 0x41]).unwrap(), "A");
    assert_eq!(decode_joliet_name(&[0x41, 0x00]).unwrap(), "\u{4100}");
    assert_eq!(
        decode_joliet_name(&ucs("\u{dc}n\u{ef}")).unwrap(),
        "\u{dc}n\u{ef}"
    );
    // A surrogate pair is one character outside the BMP.
    assert_eq!(
        decode_joliet_name(&[0xD8, 0x3D, 0xDE, 0x00]).unwrap(),
        "\u{1f600}"
    );
}

#[test]
fn joliet_names_bad_identifiers_are_errors() {
    let bad: [&[u8]; 12] = [
        &[0x00], // odd length (and the special identifier is not a name)
        &[0x01],
        &[0x00, 0x41, 0x00],       // odd
        &[0xD8, 0x3D],             // high surrogate alone
        &[0xDE, 0x00],             // low surrogate alone
        &[0xD8, 0x3D, 0x00, 0x41], // high surrogate, then not a low one
        &[0xDE, 0x00, 0xD8, 0x3D], // pair in the wrong order
        &[0x00, 0x41, 0x00, 0x00], // NUL
        &[0x00, 0x1F],             // the last control character of C.4.5
        &[0x00, 0x2F],             // '/'
        &[0x00, 0x2E],             // "."
        &[0x00, 0x2E, 0x00, 0x2E], // ".."
    ];
    for id in bad {
        assert!(
            matches!(decode_joliet_name(id), Err(Error::BadRecord(_))),
            "{id:02x?}"
        );
    }
    // The first character of the printable range is allowed, and so are the other characters C.4.5 lists.
    assert_eq!(decode_joliet_name(&[0x00, 0x20]).unwrap(), " ");
    assert_eq!(decode_joliet_name(&ucs("a:b")).unwrap(), "a:b");
    assert_eq!(decode_joliet_name(&ucs("...")).unwrap(), "...");
}

#[test]
fn joliet_names_list_a_directory_without_the_dot_entries() {
    let img = joliet_volume(&LEVEL_3, false);
    let iso = Iso::open(&img[..]).unwrap();
    let j = iso.joliet().unwrap().unwrap();
    let names: Vec<_> = iso
        .joliet_dir(j.root())
        .unwrap()
        .into_iter()
        .map(|e| (e.name, e.record.extent, e.record.is_directory()))
        .collect();
    assert_eq!(
        names,
        [
            ("Read Me.txt;1".to_string(), 22, false),
            ("Big".to_string(), 23, false),
            ("dup".to_string(), 23, false),
            ("semi;".to_string(), 25, false),
            ("v;1x".to_string(), 25, false),
            ("x;y;1".to_string(), 25, false),
            ("Ver;1".to_string(), 21, true),
            ("Dir.ext".to_string(), 21, true),
        ]
    );
    // A file is not a directory to list.
    let file = iso.joliet_lookup(&j, "Big").unwrap();
    assert_eq!(iso.joliet_dir(&file).unwrap_err(), Error::NotADirectory);
}

#[test]
fn joliet_names_lookup() {
    let img = joliet_volume(&LEVEL_3, false);
    let iso = Iso::open(&img[..]).unwrap();
    let j = iso.joliet().unwrap().unwrap();
    assert_eq!(iso.joliet_lookup(&j, "/").unwrap(), *j.root());
    assert_eq!(iso.joliet_lookup(&j, "").unwrap(), *j.root());
    let dir = iso.joliet_lookup(&j, "Dir.ext").unwrap();
    assert!(dir.is_directory());
    // The version is optional on a file, exact name otherwise; separators and empty components are skipped.
    for p in ["Read Me.txt;1", "Read Me.txt", "/Read Me.txt/"] {
        let r = iso.joliet_lookup(&j, p).unwrap();
        assert_eq!((r.extent, r.data_len), (22, README.len() as u32), "{p}");
    }
    let deep = iso
        .joliet_lookup(&j, "Dir.ext/\u{dc}n\u{ef} \u{1f600}.txt")
        .unwrap();
    assert_eq!(iso.read_file(&deep, 100).unwrap(), THIRD);
    // The data of a Joliet record is the same data the ISO tree reaches.
    let big = iso.joliet_lookup(&j, "Big").unwrap();
    assert_eq!(iso.read_file(&big, 1 << 20).unwrap(), pattern(BIG_LEN));
    let iso_big = iso.lookup("BIG").unwrap();
    assert_eq!(big.extent, iso_big.extent);
}

#[test]
fn joliet_names_lookup_misses_and_refusals() {
    let img = joliet_volume(&LEVEL_3, false);
    let iso = Iso::open(&img[..]).unwrap();
    let j = iso.joliet().unwrap().unwrap();
    for p in [
        "missing",
        "read me.txt", // case-sensitive
        "READ ME.TXT;1",
        "Read Me.txt;2", // another version
        "Read Me.txt;",
        "Read Me.txt;1;1",
        "Dir.ext;1", // a directory has no version
        "Dir.ext/missing",
        "README.TXT", // an ISO name, not a Joliet one
    ] {
        assert_eq!(
            iso.joliet_lookup(&j, p).unwrap_err(),
            Error::NotFound,
            "{p}"
        );
    }
    assert_eq!(
        iso.joliet_lookup(&j, "Big/x").unwrap_err(),
        Error::NotADirectory
    );
    for p in [".", "..", "Dir.ext/..", "./Big"] {
        assert_eq!(
            iso.joliet_lookup(&j, p).unwrap_err(),
            Error::InvalidPath,
            "{p}"
        );
    }
}

#[test]
fn joliet_names_only_digits_after_the_last_semicolon_are_a_version() {
    let img = joliet_volume(&LEVEL_3, false);
    let iso = Iso::open(&img[..]).unwrap();
    let j = iso.joliet().unwrap().unwrap();
    for p in ["semi;", "v;1x"] {
        assert_eq!(iso.joliet_lookup(&j, p).unwrap().extent, 25, "{p}");
    }
    // The last `;` starts the version, and a directory has none.
    assert_eq!(iso.joliet_lookup(&j, "x;y").unwrap().extent, 25);
    assert!(iso.joliet_lookup(&j, "Ver;1").unwrap().is_directory());
    for p in ["semi", "v", "x", "Ver"] {
        assert_eq!(
            iso.joliet_lookup(&j, p).unwrap_err(),
            Error::NotFound,
            "{p}"
        );
    }
}

#[test]
fn joliet_names_do_not_read_system_use_entries() {
    // The Joliet record `Read Me.txt;1` carries an `NM` entry naming it `nope`; Rock Ridge is the primary
    // tree's, so the Joliet name is the only one that tree has.
    let img = joliet_volume(&LEVEL_3, true);
    let iso = Iso::open(&img[..]).unwrap();
    let j = iso.joliet().unwrap().unwrap();
    assert_eq!(iso.joliet_lookup(&j, "nope").unwrap_err(), Error::NotFound);
    assert!(iso.joliet_lookup(&j, "Read Me.txt").is_ok());
    assert_eq!(iso.joliet_dir(j.root()).unwrap()[0].name, "Read Me.txt;1");
}

#[test]
fn joliet_names_a_bad_name_in_a_directory_is_an_error() {
    let mut img = joliet_volume(&LEVEL_3, false);
    // Make the first name of the Joliet root (record 3, after two 34-byte records) a lone high surrogate:
    // identifier bytes start 33 bytes into the record.
    let at = 20 * SECTOR + 34 + 34 + 33;
    img[at] = 0xD8;
    img[at + 1] = 0x00;
    let iso = Iso::open(&img[..]).unwrap();
    let j = iso.joliet().unwrap().unwrap();
    assert!(matches!(iso.joliet_dir(j.root()), Err(Error::BadRecord(_))));
    assert!(matches!(
        iso.joliet_lookup(&j, "Big"),
        Err(Error::BadRecord(_))
    ));
}

#[test]
fn joliet_names_a_directory_over_the_cap_or_outside_the_volume_is_an_error() {
    let mut img = joliet_volume(&LEVEL_3, false);
    // The Joliet root's own `.` record, as the descriptor's root record names it: data length of 32 MiB.
    let mut d = img[17 * SECTOR..18 * SECTOR].to_vec();
    d[156 + 10..156 + 18].copy_from_slice(&common::b32(32 * 1024 * 1024));
    put(&mut img, 17, &d);
    let iso = Iso::open(&img[..]).unwrap();
    let j = iso.joliet().unwrap().unwrap();
    assert_eq!(iso.joliet_dir(j.root()).unwrap_err(), Error::TooLarge);
    // An extent past the volume space.
    d[156 + 10..156 + 18].copy_from_slice(&common::b32(2048));
    d[156 + 2..156 + 10].copy_from_slice(&common::b32(40));
    put(&mut img, 17, &d);
    let iso = Iso::open(&img[..]).unwrap();
    let j = iso.joliet().unwrap().unwrap();
    assert_eq!(iso.joliet_dir(j.root()).unwrap_err(), Error::OutOfVolume);
}

// ---- joliet.names: the caller chooses which names win ----

const ALL: [NameSpace; 3] = [NameSpace::RockRidge, NameSpace::Joliet, NameSpace::Iso];

fn extent_of(iso: &Iso<&[u8]>, path: &str, order: &[NameSpace]) -> Result<u32, Error> {
    iso.lookup_in(path, order).map(|r| r.extent)
}

#[test]
fn joliet_names_the_caller_chooses_the_precedence() {
    use NameSpace::{Iso as I, Joliet as J, RockRidge as R};
    // `dup` is a Rock Ridge name of the record at extent 22, a Joliet name for extent 23 and the ISO name
    // `DUP.;1` of extent 25: each namespace answers differently.
    let img = joliet_volume(&LEVEL_3, true);
    let iso = Iso::open(&img[..]).unwrap();
    assert_eq!(extent_of(&iso, "dup", &[R, J, I]), Ok(22));
    assert_eq!(extent_of(&iso, "dup", &[R]), Ok(22));
    assert_eq!(extent_of(&iso, "dup", &[J, R, I]), Ok(23));
    assert_eq!(extent_of(&iso, "dup", &[J]), Ok(23));
    assert_eq!(
        extent_of(&iso, "dup", &[I, J, R]),
        Ok(25),
        "the ISO name DUP.;1 matches without case"
    );
    assert_eq!(extent_of(&iso, "DUP", &[I]), Ok(25));
    assert_eq!(extent_of(&iso, "DUP", &[R, J, I]), Ok(25));
    // There is no default: nothing listed finds nothing.
    assert_eq!(extent_of(&iso, "dup", &[]), Err(Error::NotFound));
    // A namespace that lacks the name is skipped, in the order given.
    assert_eq!(extent_of(&iso, "Read Me.txt", &ALL), Ok(22));
    assert_eq!(
        extent_of(&iso, "Read Me.txt", &[R, I]),
        Err(Error::NotFound)
    );
    assert_eq!(extent_of(&iso, "README.TXT", &[J, I]), Ok(22));
    assert_eq!(extent_of(&iso, "README.TXT", &[J]), Err(Error::NotFound));
    assert_eq!(
        extent_of(&iso, "Dir.ext/\u{dc}n\u{ef} \u{1f600}.txt", &ALL),
        Ok(25)
    );
    // Rock Ridge matches byte for byte; the ISO tree ignores case.
    assert_eq!(extent_of(&iso, "DUP", &[R]), Err(Error::NotFound));
    assert_eq!(extent_of(&iso, "readme.txt", &[I]), Ok(22));
    assert_eq!(extent_of(&iso, "readme.txt", &[J]), Err(Error::NotFound));
    // The root is the root of whichever tree answers first.
    assert_eq!(extent_of(&iso, "/", &[J]), Ok(20));
    assert_eq!(extent_of(&iso, "/", &[I]), Ok(19));
    assert_eq!(extent_of(&iso, "/", &[R]), Ok(19));
    assert_eq!(iso.lookup_in("..", &ALL).unwrap_err(), Error::InvalidPath);
}

#[test]
fn joliet_names_a_volume_without_the_namespace_skips_it() {
    // No SUSP: Rock Ridge has nothing; no SVD: Joliet has nothing.
    let img = joliet_volume(&LEVEL_3, false);
    let iso = Iso::open(&img[..]).unwrap();
    assert_eq!(
        extent_of(&iso, "DUP", &[NameSpace::RockRidge, NameSpace::Iso]),
        Ok(25)
    );
    assert_eq!(
        extent_of(&iso, "dup", &[NameSpace::RockRidge]),
        Err(Error::NotFound)
    );
    let img = volume();
    let iso = Iso::open(&img[..]).unwrap();
    assert_eq!(
        extent_of(&iso, "README.TXT", &[NameSpace::Joliet, NameSpace::Iso]),
        Ok(20)
    );
    assert_eq!(
        extent_of(&iso, "README.TXT", &[NameSpace::Joliet]),
        Err(Error::NotFound)
    );
}

#[test]
fn joliet_names_a_damaged_tree_stops_the_search() {
    // A bad Joliet name is an error, not a reason to fall back to the ISO names.
    let mut img = joliet_volume(&LEVEL_3, false);
    let at = 20 * SECTOR + 34 + 34 + 33;
    img[at] = 0xD8;
    img[at + 1] = 0x00;
    let iso = Iso::open(&img[..]).unwrap();
    assert!(matches!(
        iso.lookup_in("README.TXT", &[NameSpace::Joliet, NameSpace::Iso]),
        Err(Error::BadRecord(_))
    ));
    assert_eq!(
        extent_of(&iso, "README.TXT", &[NameSpace::Iso, NameSpace::Joliet]),
        Ok(22)
    );
    // A descriptor that does not parse stops it too.
    let mut img = joliet_volume(&LEVEL_3, false);
    img[17 * SECTOR + 6] = 9;
    let iso = Iso::open(&img[..]).unwrap();
    assert!(
        iso.lookup_in("README.TXT", &[NameSpace::Joliet, NameSpace::Iso])
            .is_err()
    );
}
