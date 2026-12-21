//! Tests of the `fat.dir.entry` and `fat.dir.name` rows of ROADMAP.md (S20, S21, S22, S30), plus the
//! still-ignored stubs of `fat.dir.walk`, which another change fills in.
#![allow(clippy::cast_possible_truncation)]

mod common;
use common::K;
use common::img::{Img, lfn_entries};
use fatkit::volume::Volume;

use fatkit::dirent::{
    ATTR_ARCHIVE, ATTR_DIRECTORY, ATTR_HIDDEN, ATTR_LONG_NAME, ATTR_READ_ONLY, ATTR_SYSTEM,
    ATTR_VOLUME_ID, DirEntry, ShortClass, ShortEntry,
};
use fatkit::name::ShortName;
use fatkit::{Error, Kind};

fn raw_entry(name: &[u8; 11], attr: u8) -> [u8; 32] {
    let mut e = [0u8; 32];
    e[..11].copy_from_slice(name);
    e[11] = attr;
    e
}

fn short(buf: &[u8]) -> ShortEntry {
    match DirEntry::parse(buf).unwrap() {
        DirEntry::Short(s) => s,
        other => panic!("expected a short entry, got {other:?}"),
    }
}

#[test]
fn entry_end_marker_stops_the_walk() {
    let mut e = raw_entry(b"FOO     BAR", ATTR_ARCHIVE);
    e[0] = 0x00;
    assert_eq!(DirEntry::parse(&e), Ok(DirEntry::End));
    // End wins over any attribute, even a long-name one.
    let mut l = [0u8; 32];
    l[11] = ATTR_LONG_NAME;
    assert_eq!(DirEntry::parse(&l), Ok(DirEntry::End));
    // A buffer shorter than an entry is an error, not a panic.
    assert_eq!(DirEntry::parse(&e[..31]), Err(Error::Truncated));
    assert_eq!(DirEntry::parse(&[]), Err(Error::Truncated));
}

#[test]
fn entry_deleted_entry_skipped() {
    let mut e = raw_entry(b"FOO     BAR", ATTR_ARCHIVE);
    e[0] = 0xE5;
    assert_eq!(DirEntry::parse(&e), Ok(DirEntry::Free));
    // A deleted long part is Free, not a long part (S30: first byte not 0xE5).
    let mut l = raw_entry(&[0; 11], ATTR_LONG_NAME);
    l[0] = 0xE5;
    assert_eq!(DirEntry::parse(&l), Ok(DirEntry::Free));
}

#[test]
fn entry_escaped_first_byte() {
    let e = raw_entry(b"\x05AB     TXT", 0);
    let s = short(&e);
    assert_eq!(s.name[0], 0xE5);
    assert_eq!(s.raw_name[0], 0x05);
    assert_eq!(&s.name[1..], &s.raw_name[1..]);
    // An ordinary first byte is untouched.
    assert_eq!(short(&raw_entry(b"ABC     TXT", 0)).name[0], b'A');
    // The joined name carries the mapped byte.
    assert_eq!(ShortName::from_raw(&s.raw_name).as_bytes()[0], 0xE5);
}

#[test]
fn entry_attribute_bits() {
    let pairs = [
        (ATTR_READ_ONLY, 0),
        (ATTR_HIDDEN, 1),
        (ATTR_SYSTEM, 2),
        (ATTR_VOLUME_ID, 3),
        (ATTR_DIRECTORY, 4),
        (ATTR_ARCHIVE, 5),
    ];
    for (bit, idx) in pairs {
        let s = short(&raw_entry(b"X          ", bit));
        let flags = [
            s.is_read_only(),
            s.is_hidden(),
            s.is_system(),
            s.has_volume_id_bit(),
            s.has_directory_bit(),
            s.is_archive(),
        ];
        for (i, f) in flags.iter().enumerate() {
            assert_eq!(*f, i == idx, "attr {bit:#04x} flag {i}");
        }
    }
    assert_eq!(ATTR_LONG_NAME, 0x0F);
    // Classification per S30.
    let class = |a| short(&raw_entry(b"X          ", a)).class();
    assert_eq!(class(0), ShortClass::File);
    assert_eq!(class(ATTR_ARCHIVE), ShortClass::File);
    assert_eq!(class(ATTR_DIRECTORY), ShortClass::Directory);
    assert_eq!(class(ATTR_VOLUME_ID), ShortClass::VolumeLabel);
    assert_eq!(class(ATTR_DIRECTORY | ATTR_VOLUME_ID), ShortClass::Invalid);
    assert!(short(&raw_entry(b"X          ", ATTR_VOLUME_ID)).is_volume_label());
    assert!(short(&raw_entry(b"X          ", 0x18)).is_invalid());
    // Reserved top bits and NTRes are never an error and do not make a long part.
    let mut e = raw_entry(b"X          ", 0xC0 | ATTR_ARCHIVE);
    e[12] = 0xFF;
    assert_eq!(short(&e).class(), ShortClass::File);
    // Exactly the long-name combination, under the mask, is a long part; one bit short is a short entry.
    assert!(matches!(
        DirEntry::parse(&raw_entry(b"\x01          ", 0x0F)),
        Ok(DirEntry::Long(_))
    ));
    assert!(matches!(
        DirEntry::parse(&raw_entry(b"\x01          ", 0xCF)),
        Ok(DirEntry::Long(_))
    ));
    assert!(matches!(
        DirEntry::parse(&raw_entry(b"\x01          ", 0x07)),
        Ok(DirEntry::Short(_))
    ));
    assert!(matches!(
        DirEntry::parse(&raw_entry(b"\x01          ", 0x2F)),
        Ok(DirEntry::Short(_))
    ));
    // A directory entry's size is not used (S22).
    let mut d = raw_entry(b"SUB        ", ATTR_DIRECTORY);
    d[28..32].copy_from_slice(&1234u32.to_le_bytes());
    assert_eq!(short(&d).size_bytes(), 0);
    assert_eq!(short(&d).size, 1234);
}

#[test]
fn entry_first_cluster_halves() {
    let mut e = raw_entry(b"FILE       ", ATTR_ARCHIVE);
    e[20..22].copy_from_slice(&0x0001u16.to_le_bytes());
    e[26..28].copy_from_slice(&0x0002u16.to_le_bytes());
    e[28..32].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
    let s = short(&e);
    assert_eq!(s.first_cluster(Kind::Fat32), 0x0001_0002);
    assert_eq!(s.first_cluster(Kind::Fat16), 2);
    assert_eq!(s.first_cluster(Kind::Fat12), 2);
    assert!(s.high_word_set_on_fat12_16(Kind::Fat16));
    assert!(s.high_word_set_on_fat12_16(Kind::Fat12));
    assert!(!s.high_word_set_on_fat12_16(Kind::Fat32));
    assert_eq!(s.size, 0xDEAD_BEEF);
    // Field offsets: each of the remaining words lands where S20 puts it.
    let mut f = raw_entry(b"FILE       ", 0);
    f[13] = 7;
    f[14..16].copy_from_slice(&0x1111u16.to_le_bytes());
    f[16..18].copy_from_slice(&0x2222u16.to_le_bytes());
    f[18..20].copy_from_slice(&0x3333u16.to_le_bytes());
    f[22..24].copy_from_slice(&0x4444u16.to_le_bytes());
    f[24..26].copy_from_slice(&0x5555u16.to_le_bytes());
    f[12] = 0x18;
    let s = short(&f);
    assert_eq!(s.nt_res, 0x18);
    assert_eq!(
        (
            s.crt_time_tenth,
            s.crt_time,
            s.crt_date,
            s.acc_date,
            s.wrt_time,
            s.wrt_date
        ),
        (7, 0x1111, 0x2222, 0x3333, 0x4444, 0x5555)
    );
    assert!(!short(&raw_entry(b"FILE       ", 0)).high_word_set_on_fat12_16(Kind::Fat16));
}

#[test]
fn name_join_with_and_without_extension() {
    let n = |raw: &[u8; 11]| ShortName::from_raw(raw);
    assert_eq!(n(b"FOO     BAR").as_bytes(), b"FOO.BAR");
    assert_eq!(n(b"FOO        ").as_bytes(), b"FOO");
    assert_eq!(n(b"PICKLE  A  ").as_bytes(), b"PICKLE.A");
    assert_eq!(n(b"PRETTYBGBIG").as_bytes(), b"PRETTYBG.BIG");
    assert_eq!(n(b"A B     C D").as_bytes(), b"A B.C D");
    assert_eq!(n(b"FOO     BAR").to_vec(), b"FOO.BAR".to_vec());
    assert_eq!(n(b"PRETTYBGBIG").as_bytes().len(), 12);
    assert!(!n(b"FOO     BAR").has_illegal_bytes());
    // Non-ASCII OEM bytes are kept as bytes and become '_' in the ASCII view.
    let o = n(b"CAF\x82    TXT");
    assert_eq!(o.as_bytes(), b"CAF\x82.TXT");
    assert_eq!(o.to_ascii_lossy(), "CAF_.TXT");
    assert!(!o.has_illegal_bytes());
}

#[test]
fn name_dot_entries_only_first_two() {
    // The predicates recognise exactly the two names of S22; which entries of a directory may be them is the
    // walk's policy (fat.dir.walk).
    let dot = raw_entry(b".          ", ATTR_DIRECTORY);
    let dotdot = raw_entry(b"..         ", ATTR_DIRECTORY);
    assert!(short(&dot).is_dot() && !short(&dot).is_dotdot());
    assert!(short(&dotdot).is_dotdot() && !short(&dotdot).is_dot());
    assert!(!short(&raw_entry(b"...        ", ATTR_DIRECTORY)).is_dot());
    assert!(!short(&raw_entry(b"...        ", ATTR_DIRECTORY)).is_dotdot());
    assert!(!short(&raw_entry(b".A         ", ATTR_DIRECTORY)).is_dot());
    assert!(!short(&raw_entry(b".         X", ATTR_DIRECTORY)).is_dot());
    assert!(!short(&raw_entry(b"..        X", ATTR_DIRECTORY)).is_dotdot());
    assert!(!short(&raw_entry(b"FOO        ", 0)).is_dot());
    // The dot names join to themselves and are not reported as illegal; three dots are.
    let d = ShortName::from_raw(b".          ");
    assert_eq!(d.as_bytes(), b".");
    assert!(!d.has_illegal_bytes());
    let dd = ShortName::from_raw(b"..         ");
    assert_eq!(dd.as_bytes(), b"..");
    assert!(!dd.has_illegal_bytes());
    assert!(ShortName::from_raw(b"...        ").has_illegal_bytes());
}

#[test]
fn name_invalid_bytes_do_not_panic() {
    // Every byte value at every position: never a panic, and the result is at most 12 bytes.
    for pos in 0..11 {
        for b in 0..=u8::MAX {
            let mut raw = *b"ABCDEFGHIJK";
            raw[pos] = b;
            let n = ShortName::from_raw(&raw);
            assert!(n.as_bytes().len() <= 12);
            let _ = n.to_ascii_lossy();
        }
    }
    // The illegal set of S21, one byte at a time in the middle of a name.
    let illegal = [
        0x01, 0x1F, 0x22, 0x2A, 0x2B, 0x2C, 0x2E, 0x2F, 0x3A, 0x3B, 0x3C, 0x3D, 0x3E, 0x3F, 0x5B,
        0x5C, 0x5D, 0x7C,
    ];
    for b in 0..=u8::MAX {
        let mut raw = *b"ABCDEFGHIJK";
        raw[3] = b;
        let expect = b < 0x20 || illegal.contains(&b) || b.is_ascii_lowercase();
        let n = ShortName::from_raw(&raw);
        assert_eq!(n.has_illegal_bytes(), expect, "byte {b:#04x}");
        assert!(!n.as_bytes().is_empty(), "illegal names are still returned");
    }
    // 0x05 is legal only as the first byte; a leading space is reported.
    assert!(!ShortName::from_raw(b"\x05BC     TXT").has_illegal_bytes());
    assert!(ShortName::from_raw(b"AB\x05     TXT").has_illegal_bytes());
    assert!(ShortName::from_raw(b" BC     TXT").has_illegal_bytes());
    // An all-space name is empty, not a panic.
    let blank = ShortName::from_raw(b"           ");
    assert_eq!(blank.as_bytes().len(), 0);
}

#[test]
fn walk_subdirectory_lookup() {
    let mut img = Img::new(K::F16, 5000, 1);
    let sub = img.short(b"SUB        ", 0x10, 3, 0);
    let hello = img.short(b"HELLO   TXT", 0x20, 5, 11);
    let long_short = b"ALONGF~1TXT";
    let mut sub_entries = img.dot_entries(3, 0).to_vec();
    sub_entries.push(hello);
    sub_entries.extend(lfn_entries("A Long File Name.txt", long_short));
    sub_entries.push(img.short(long_short, 0x20, 6, 12));
    img.chain(&[3]);
    img.chain(&[5]);
    img.chain(&[6]);
    img.put_root(&[sub]);
    img.put_dir(3, &sub_entries);
    let vol = Volume::open(img.src).unwrap();
    // case-insensitive, either separator (S29, policy D-F5)
    let e = vol.resolve("sub/hello.txt").unwrap().unwrap();
    assert_eq!(
        (e.name().as_str(), e.size(), e.first_cluster),
        ("HELLO.TXT", 11, 5)
    );
    let e = vol.resolve(r"SUB\a LONG file NAME.TXT").unwrap().unwrap();
    assert_eq!(e.name(), "A Long File Name.txt");
    // the short name of a long-named file still finds it
    assert!(vol.resolve("/sub/alongf~1.txt").unwrap().is_some());
    assert!(vol.resolve("sub/missing").unwrap().is_none());
    assert!(vol.resolve("nosuch/hello.txt").unwrap().is_none());
    // `.` and `..` are not entries of a listing (S22), and `..` in a path is refused
    let names: Vec<String> = vol
        .read_dir(vol.resolve("sub").unwrap().unwrap().dir_ref().unwrap())
        .unwrap()
        .map(|e| e.unwrap().name())
        .collect();
    assert_eq!(names, ["HELLO.TXT", "A Long File Name.txt"]);
    assert!(matches!(vol.resolve("sub/../sub"), Err(Error::Invalid(_))));
    // a file is not a directory
    assert!(matches!(
        vol.resolve("sub/hello.txt/x"),
        Err(Error::Invalid(_))
    ));
    // walk visits everything once, with depths
    let mut seen = Vec::new();
    vol.walk(&mut |w| {
        seen.push((w.depth, w.entry.name()));
        Ok(())
    })
    .unwrap();
    assert_eq!(
        seen,
        [
            (0, "SUB".to_string()),
            (1, "HELLO.TXT".to_string()),
            (1, "A Long File Name.txt".to_string())
        ]
    );
}

#[test]
fn walk_directory_cycle_refused() {
    // a directory that contains itself
    let mut img = Img::new(K::F16, 5000, 1);
    let looped = img.short(b"LOOP       ", 0x10, 3, 0);
    img.chain(&[3]);
    img.put_root(&[looped]);
    let mut d = img.dot_entries(3, 0).to_vec();
    d.push(looped);
    img.put_dir(3, &d);
    let vol = Volume::open(img.src).unwrap();
    assert!(matches!(
        vol.walk(&mut |_| Ok(())),
        Err(Error::Corrupt("directory cycle"))
    ));
    // a directory that contains its parent: 3 -> 4 -> 3
    let mut img = Img::new(K::F16, 5000, 1);
    let a = img.short(b"A          ", 0x10, 3, 0);
    let b = img.short(b"B          ", 0x10, 4, 0);
    img.chain(&[3]);
    img.chain(&[4]);
    img.put_root(&[a]);
    img.put_dir(3, &[b]);
    img.put_dir(4, &[a]);
    let vol = Volume::open(img.src).unwrap();
    assert!(matches!(
        vol.walk(&mut |_| Ok(())),
        Err(Error::Corrupt("directory cycle"))
    ));
    // a subdirectory entry with no first cluster is corrupt, not a root alias (S22)
    let mut img = Img::new(K::F16, 5000, 1);
    let z = img.short(b"ZERO       ", 0x10, 0, 0);
    img.put_root(&[z]);
    let vol = Volume::open(img.src).unwrap();
    assert!(matches!(vol.walk(&mut |_| Ok(())), Err(Error::Corrupt(_))));
}

#[test]
fn walk_depth_cap_enforced() {
    // `levels` nested directories, directory i at cluster 3 + i
    let build = |levels: u32| {
        let mut img = Img::new(K::F16, 5000, 1);
        for i in 0..levels {
            img.chain(&[3 + i]);
            let child = img.short(b"D          ", 0x10, 4 + i, 0);
            if i + 1 < levels {
                img.put_dir(3 + i, &[child]);
            }
        }
        let first = img.short(b"D          ", 0x10, 3, 0);
        img.put_root(&[first]);
        Volume::open(img.src).unwrap()
    };
    let ok = build(fatkit::dir::MAX_DEPTH as u32);
    assert!(ok.walk(&mut |_| Ok(())).is_ok());
    let deep = build(fatkit::dir::MAX_DEPTH as u32 + 1);
    assert!(matches!(deep.walk(&mut |_| Ok(())), Err(Error::Limit(_))));
    // a path of more components than the cap is refused before any lookup
    let path = "d/".repeat(fatkit::dir::MAX_DEPTH + 1);
    assert!(matches!(ok.resolve(&path), Err(Error::Limit(_))));
    let long = "x".repeat(fatkit::dir::MAX_PATH_BYTES + 1);
    assert!(matches!(ok.resolve(&long), Err(Error::Limit(_))));
}

#[test]
fn walk_entry_count_cap_enforced() {
    // Six levels of 16 directories each, every one pointing at the next level's cluster: no cycle,
    // but 16^k entries below. The walk must stop at its budget, not run to the end.
    let mut img = Img::new(K::F16, 5000, 1);
    let entries_to = |img: &Img, c: u32| -> Vec<[u8; 32]> {
        (0..16)
            .map(|_| img.short(b"D          ", 0x10, c, 0))
            .collect()
    };
    let root = entries_to(&img, 3);
    img.put_root(&root);
    for level in 0..6u32 {
        img.chain(&[3 + level]);
        let next = entries_to(&img, 4 + level);
        img.put_dir(3 + level, &next);
    }
    img.chain(&[9]);
    let vol = Volume::open(img.src).unwrap();
    let mut visited = 0u64;
    let r = vol.walk_with_budget(1000, &mut |_| {
        visited += 1;
        Ok(())
    });
    assert!(matches!(r, Err(Error::Limit(_))));
    assert_eq!(visited, 1000);
    // with a budget that covers the tree, the same walk finishes (a one-level tree)
    let mut small = Img::new(K::F16, 5000, 1);
    let root: Vec<[u8; 32]> = (0..16)
        .map(|_| small.short(b"F          ", 0x20, 0, 0))
        .collect();
    small.put_root(&root);
    let vol = Volume::open(small.src).unwrap();
    assert!(vol.walk_with_budget(16, &mut |_| Ok(())).is_ok());
    assert!(matches!(
        vol.walk_with_budget(15, &mut |_| Ok(())),
        Err(Error::Limit(_))
    ));
    assert_eq!(fatkit::dir::MAX_WALK_ENTRIES, 1 << 22);
    assert_eq!(fatkit::dir::MAX_DIR_BYTES, 65_536 * 32); // S31
}

#[test]
fn walk_dot_entries_are_recognised_only_in_the_first_two_slots() {
    use fatkit::volume::DirRef;
    let mut img = Img::new(K::F16, 5000, 1);
    let d = img.short(b"SUB        ", 0x10, 3, 0);
    let e = img.short(b"AFTER   TXT", 0x20, 0, 0);
    img.chain(&[3]);
    img.chain(&[4]);
    img.put_root(&[d, img.short(b"SWAP       ", 0x10, 4, 0)]);
    // SUB: `.`, `..`, then a third entry that is also named `.`, then a file
    let mut sub = img.dot_entries(3, 0).to_vec();
    sub.push(img.short(b".          ", 0x20, 0, 0));
    sub.push(e);
    img.put_dir(3, &sub);
    // SWAP: `..` before `.`: neither is in the slot S22 gives it, so both are ordinary entries
    let swapped = [
        img.short(b"..         ", 0x10, 0, 0),
        img.short(b".          ", 0x10, 4, 0),
    ];
    img.put_dir(4, &swapped);
    let vol = Volume::open(img.src).unwrap();
    let names = |c: u32| -> Vec<String> {
        vol.read_dir(DirRef {
            cluster: c,
            is_root: false,
        })
        .unwrap()
        .map(|e| e.unwrap().name())
        .collect()
    };
    assert_eq!(names(3), [".", "AFTER.TXT"]);
    assert_eq!(names(4), ["..", "."]);
    // a directory with no valid first cluster cannot be opened (S22)
    for c in [0, 1, 5002] {
        assert!(matches!(
            vol.read_dir(DirRef {
                cluster: c,
                is_root: false
            }),
            Err(Error::Corrupt(_))
        ));
    }
}

#[test]
fn walk_skips_labels_and_resolve_skips_dot_components() {
    let mut img = Img::new(K::F16, 5000, 1);
    let label = img.short(b"MYDISK     ", 0x08, 0, 0);
    let d = img.short(b"SUB        ", 0x10, 3, 0);
    img.chain(&[3]);
    img.put_root(&[label, d]);
    let mut sub = img.dot_entries(3, 0).to_vec();
    sub.push(img.short(b"HELLO   TXT", 0x20, 0, 0));
    img.put_dir(3, &sub);
    let vol = Volume::open(img.src).unwrap();
    assert_eq!(vol.read_dir(vol.root()).unwrap().count(), 2); // the listing shows the label
    let mut seen = Vec::new();
    vol.walk(&mut |w| {
        seen.push(w.entry.name());
        Ok(())
    })
    .unwrap();
    assert_eq!(seen, ["SUB", "HELLO.TXT"]); // the walk does not
    assert!(vol.resolve("MYDISK").unwrap().is_none()); // a label is not a file or directory
    assert!(vol.resolve("./sub/./hello.txt").unwrap().is_some());
    assert!(vol.resolve("").unwrap().is_none());
}

#[test]
fn walk_directory_over_the_size_cap_is_refused() {
    // 64 KiB clusters, so a 65,536-entry directory (the S31 limit) is 32 clusters
    let build = |clusters: u32| {
        let mut img = Img::new(K::F16, 5000, 128);
        let list: Vec<u32> = (3..3 + clusters).collect();
        img.chain(&list);
        let file = img.short(b"F          ", 0x20, 0, 0);
        let cluster: Vec<u8> = (0..2048).flat_map(|_| file).collect();
        for c in &list {
            img.put_cluster(*c, &cluster);
        }
        let d = img.short(b"BIG        ", 0x10, 3, 0);
        img.put_root(&[d]);
        Volume::open(img.src).unwrap()
    };
    let at_cap = build(32);
    let big = at_cap.resolve("big").unwrap().unwrap().dir_ref().unwrap();
    assert_eq!(at_cap.read_dir(big).unwrap().flatten().count(), 65_536);
    assert!(at_cap.read_dir(big).unwrap().all(|e| e.is_ok()));
    let over = build(33);
    let big = over.resolve("big").unwrap().unwrap().dir_ref().unwrap();
    let items: Vec<_> = over.read_dir(big).unwrap().collect();
    assert_eq!(items.len(), 65_537);
    assert!(items[..65_536].iter().all(Result::is_ok));
    assert!(matches!(items[65_536], Err(Error::Limit(_))));
}

#[test]
fn walk_from_a_subdirectory_counts_depth_from_there_and_still_detects_cycles() {
    let mut img = Img::new(K::F16, 5000, 1);
    let sub = img.short(b"SUB        ", 0x10, 3, 0);
    let inner = img.short(b"INNER      ", 0x10, 4, 0);
    img.chain(&[3]);
    img.chain(&[4]);
    img.chain(&[5]);
    img.put_root(&[sub, img.short(b"TOP     TXT", 0x20, 0, 0)]);
    img.put_dir(3, &[inner, img.short(b"A       TXT", 0x20, 0, 0)]);
    img.put_dir(4, &[img.short(b"B       TXT", 0x20, 0, 0)]);
    let vol = Volume::open(img.src).unwrap();
    let start = vol.resolve("sub").unwrap().unwrap().dir_ref().unwrap();
    let mut seen = Vec::new();
    vol.walk_dir_with_budget(start, 100, &mut |w| {
        seen.push((w.depth, w.entry.name()));
        Ok(())
    })
    .unwrap();
    assert_eq!(
        seen,
        [
            (0, "INNER".to_string()),
            (1, "B.TXT".to_string()),
            (0, "A.TXT".to_string())
        ]
    );
    // the budget applies to the subtree only
    assert!(matches!(
        vol.walk_dir_with_budget(start, 2, &mut |_| Ok(())),
        Err(Error::Limit(_))
    ));
    // a subdirectory that points back at the directory the walk started in is a cycle
    let mut img = Img::new(K::F16, 5000, 1);
    let a = img.short(b"A          ", 0x10, 3, 0);
    let back = img.short(b"BACK       ", 0x10, 3, 0);
    img.chain(&[3]);
    img.put_root(&[a]);
    img.put_dir(3, &[back]);
    let vol = Volume::open(img.src).unwrap();
    let start = vol.resolve("a").unwrap().unwrap().dir_ref().unwrap();
    assert!(matches!(
        vol.walk_dir_with_budget(start, 100, &mut |_| Ok(())),
        Err(Error::Corrupt("directory cycle"))
    ));
}

#[test]
fn entry_walk_stops_at_the_end_marker_and_skips_deleted_entries() {
    let mut img = Img::new(K::F16, 5000, 1);
    let first = img.short(b"FIRST      ", 0x20, 0, 0);
    let mut deleted = img.short(b"GONE       ", 0x20, 0, 0);
    deleted[0] = 0xE5;
    let second = img.short(b"SECOND     ", 0x20, 0, 0);
    let mut end = [0u8; 32];
    end[11] = ATTR_ARCHIVE;
    let past = img.short(b"PAST       ", 0x20, 0, 0);
    img.put_root(&[first, deleted, second, end, past]);
    let vol = Volume::open(img.src).unwrap();
    let names: Vec<String> = vol
        .read_dir(vol.root())
        .unwrap()
        .map(|e| e.unwrap().name())
        .collect();
    assert_eq!(names, ["FIRST", "SECOND"]);
}

#[test]
fn entry_a_listed_fat32_entry_joins_both_cluster_halves() {
    let mut img = Img::new(K::F32, 70_000, 1);
    let far = img.short(b"FAR        ", 0x20, 0x0001_0004, 0);
    img.put_root(&[far]);
    let vol = Volume::open(img.src).unwrap();
    assert_eq!(
        vol.resolve("far").unwrap().unwrap().first_cluster,
        0x0001_0004
    );
}

#[test]
fn walk_lookup_ranks_full_matches_above_trimmed_ones() {
    let mut img = Img::new(K::F16, 5000, 1);
    // Each wanted name is first answered by an entry that needs its trailing period ignored, and
    // then by one that matches as it is: by its long name in another case, or by its short alias.
    let mut root = lfn_entries("long name.", b"TRIM1      ");
    root.push(img.short(b"TRIM1      ", 0x20, 0, 1));
    root.extend(lfn_entries("LONG NAME", b"WHOLE1     "));
    root.push(img.short(b"WHOLE1     ", 0x20, 0, 2));
    root.extend(lfn_entries("alias.", b"TRIM2      "));
    root.push(img.short(b"TRIM2      ", 0x20, 0, 3));
    root.extend(lfn_entries("something else", b"ALIAS      "));
    root.push(img.short(b"ALIAS      ", 0x20, 0, 4));
    img.put_root(&root);
    let vol = Volume::open(img.src).unwrap();
    let size = |name: &str| vol.resolve(name).unwrap().unwrap().size();
    assert_eq!(size("Long Name"), 2);
    assert_eq!(size("alias"), 4);
}

#[test]
fn walk_directory_entry_without_a_cluster_has_no_dir_ref() {
    for cluster in [0, 1] {
        let mut img = Img::new(K::F16, 5000, 1);
        let d = img.short(b"ZERO       ", 0x10, cluster, 0);
        img.put_root(&[d]);
        let vol = Volume::open(img.src).unwrap();
        let entry = vol.resolve("zero").unwrap().unwrap();
        assert_eq!(
            entry.dir_ref(),
            Err(Error::Corrupt("directory without a first cluster"))
        );
    }
}

#[test]
fn walk_lookup_keeps_a_match_found_before_a_broken_chain() {
    let mut img = Img::new(K::F16, 5000, 1);
    let sub = img.short(b"SUB        ", 0x10, 3, 0);
    img.put_root(&[sub]);
    // One cluster, full, whose FAT entry is free: reading past it is an error.
    let mut deleted = img.short(b"GONE       ", 0x20, 0, 0);
    deleted[0] = 0xE5;
    let mut entries = img.dot_entries(3, 0).to_vec();
    entries.push(img.short(b"NAME       ", 0x20, 0, 7));
    entries.resize(16, deleted);
    img.put_dir(3, &entries);
    let vol = Volume::open(img.src).unwrap();
    assert_eq!(vol.resolve("sub/name.").unwrap().unwrap().size(), 7);
    assert!(matches!(vol.resolve("sub/other"), Err(Error::Corrupt(_))));
}
