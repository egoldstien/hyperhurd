//! Stubs for the open rows of `ROADMAP.md` named here; each is filled in when its row is built, never deleted.

#![allow(clippy::cast_possible_truncation)]

mod common;

use common::{SECTOR, ce, nm, sp, sue, susp_volume, volume};
use isokit::{
    Attributes, Error, Iso, MAX_CONTINUATIONS, MAX_LINK_BYTES, MAX_NAME_BYTES, TimeStamp,
};

fn cat(parts: &[Vec<u8>]) -> Vec<u8> {
    parts.concat()
}

/// The entries of the record named by ISO name `A` on a volume whose only file has `su`.
fn entries_of(skip: u8, su: Vec<u8>, area: &[u8]) -> Result<Vec<[u8; 2]>, Error> {
    let img = susp_volume(skip, &[(b"A.;1", su)], area);
    let iso = Iso::open(&img[..]).unwrap();
    let susp = iso.susp().unwrap().unwrap();
    let rec = iso.read_dir(iso.root()).unwrap().pop().unwrap();
    Ok(iso
        .system_use_entries(susp, &rec)?
        .iter()
        .map(|e| e.signature)
        .collect())
}

fn name_of(su: Vec<u8>) -> Result<Option<Vec<u8>>, Error> {
    let img = susp_volume(0, &[(b"A.;1", su)], &[]);
    let iso = Iso::open(&img[..]).unwrap();
    let susp = iso.susp().unwrap().unwrap();
    let rec = iso.read_dir(iso.root()).unwrap().pop().unwrap();
    iso.alternate_name(susp, &rec)
}

#[test]
fn susp_is_detected_by_the_indicator_only() {
    let plain = volume();
    assert_eq!(Iso::open(&plain[..]).unwrap().susp(), Ok(None));
    let img = susp_volume(3, &[], &[]);
    assert_eq!(
        Iso::open(&img[..]).unwrap().susp().unwrap().unwrap().skip,
        3
    );
    // A wrong check byte is not the indicator.
    let mut bad = img.clone();
    let at = 18 * SECTOR + 34;
    assert_eq!(&bad[at..at + 2], b"SP");
    bad[at + 4] = 0;
    assert_eq!(Iso::open(&bad[..]).unwrap().susp(), Ok(None));
}

#[test]
fn susp_is_found_after_the_cd_rom_xa_bytes() {
    let mut su = vec![0x11; 14];
    su.extend(sp(14));
    let mut img = volume();
    let root = common::dir_extent(&[
        common::rec_with(18, 2048, 2, &[0], 0, &su),
        common::rec(18, 2048, 2, &[1]),
        common::rec_with(
            20,
            6,
            0,
            b"A.;1",
            0,
            &cat(&[vec![0x22; 14], nm(0, b"posix")]),
        ),
    ]);
    img[18 * SECTOR..19 * SECTOR].copy_from_slice(&root);
    let iso = Iso::open(&img[..]).unwrap();
    assert_eq!(iso.susp().unwrap().unwrap().skip, 14);
    assert_eq!(iso.lookup("posix").unwrap().identifier, b"A.;1");
    // The root's own `.` entries start where `SP` does, not after the skip.
    let dot = iso.read_dir(iso.root()).unwrap().remove(0);
    let e = iso
        .system_use_entries(iso.susp().unwrap().unwrap(), &dot)
        .unwrap();
    assert_eq!(e[0].signature, *b"SP");
}

#[test]
fn susp_entries() {
    let pd = sue(*b"PD", &[0; 3]);
    // Skipped bytes are not entries.
    let su = cat(&[vec![0xAA; 5], pd.clone()]);
    assert_eq!(entries_of(5, su, &[]), Ok(vec![*b"PD"]));
    // `ST` ends the area; what follows is not read.
    let su = cat(&[pd.clone(), sue(*b"ST", &[]), sue(*b"ZZ", &[])]);
    assert_eq!(entries_of(0, su, &[]), Ok(vec![*b"PD"]));
    // Fewer than four trailing bytes, and zero padding, are ignored.
    assert_eq!(
        entries_of(0, cat(&[pd.clone(), vec![9, 9, 9]]), &[]),
        Ok(vec![*b"PD"])
    );
    assert_eq!(
        entries_of(0, cat(&[pd.clone(), vec![0; 8]]), &[]),
        Ok(vec![*b"PD"])
    );
    // A skip past the field leaves nothing.
    assert_eq!(entries_of(200, pd, &[]), Ok(vec![]));
}

#[test]
fn susp_continuation_areas() {
    // The area at block 23, offset 100, is read after the rest of the current field.
    let second = sue(*b"BB", &[]);
    let mut area = vec![0u8; 100];
    area.extend(&second);
    let su = cat(&[ce(23, 100, second.len() as u32), sue(*b"AA", &[])]);
    assert_eq!(entries_of(0, su, &area), Ok(vec![*b"AA", *b"BB"]));
    // A chain that points at itself stops at the bound.
    let loop_area = ce(23, 0, 28);
    let got = entries_of(0, ce(23, 0, 28), &loop_area);
    assert_eq!(got, Err(Error::TooLarge));
    // Exactly the bound is allowed.
    let mut chain = Vec::new();
    for i in 1..MAX_CONTINUATIONS {
        chain.extend(ce(23, (28 * i) as u32, 28));
    }
    chain.extend(sue(*b"CC", &[0; 24]));
    assert_eq!(entries_of(0, ce(23, 0, 28), &chain), Ok(vec![*b"CC"]));
}

#[test]
fn susp_malformed_entries_are_errors() {
    let bad = |su: Vec<u8>| entries_of(0, su, &[]);
    let is_bad = |r: Result<Vec<[u8; 2]>, Error>| matches!(r, Err(Error::BadSystemUse(_)));
    assert!(is_bad(bad(vec![b'A', b'A', 3, 1])));
    assert!(is_bad(bad(vec![b'A', b'A', 9, 1])));
    assert!(is_bad(bad(cat(&[ce(23, 0, 0), ce(23, 0, 0)]))));
    let mut short = ce(23, 0, 0);
    short[2] = 27;
    assert!(is_bad(bad(short)));
    let mut version = ce(23, 0, 0);
    version[3] = 2;
    assert!(is_bad(bad(version)));
    let mut halves = ce(23, 0, 0);
    halves[4] ^= 1;
    assert_eq!(bad(halves), Err(Error::BothByteOrder("CE block")));
    assert_eq!(bad(ce(24, 0, 1)), Err(Error::OutOfVolume));
    assert_eq!(bad(ce(23, 0, 9000)), Err(Error::TooLarge));
    assert_eq!(bad(ce(u32::MAX, u32::MAX, 4)), Err(Error::OutOfVolume));
}

#[test]
fn rrip_names() {
    let img = susp_volume(
        0,
        &[
            (
                b"VMLINUZ_.;1",
                cat(&[nm(1, b"vmlinuz-"), nm(0, b"6.12.0-virt")]),
            ),
            (b"PLAIN.;1", Vec::new()),
        ],
        &[],
    );
    let iso = Iso::open(&img[..]).unwrap();
    let by_posix = iso.lookup("vmlinuz-6.12.0-virt").unwrap();
    assert_eq!(by_posix.identifier, b"VMLINUZ_.;1");
    // POSIX names are exact; ISO names still work, in any case.
    assert_eq!(iso.lookup("VMLINUZ-6.12.0-virt"), Err(Error::NotFound));
    assert_eq!(iso.lookup("vmlinuz_").unwrap(), by_posix);
    assert_eq!(iso.lookup("plain").unwrap().identifier, b"PLAIN.;1");
    assert_eq!(name_of(Vec::new()), Ok(None));
    // `CURRENT`, `PARENT` and the host-name bit carry no name.
    for flags in [2, 4, 0x20] {
        assert_eq!(name_of(nm(flags, b"")), Ok(None), "{flags}");
    }
    // A later entry after the name ended is not appended.
    assert_eq!(
        name_of(cat(&[nm(0, b"one"), nm(0, b"two")])),
        Ok(Some(b"one".to_vec()))
    );
    // A name continued into a continuation area.
    let tail = nm(0, b"tail");
    let img = susp_volume(
        0,
        &[(
            b"A.;1",
            cat(&[nm(1, b"head-"), ce(23, 0, tail.len() as u32)]),
        )],
        &tail,
    );
    assert!(Iso::open(&img[..]).unwrap().lookup("head-tail").is_ok());
}

#[test]
fn rrip_an_exact_posix_name_beats_an_iso_match() {
    let img = susp_volume(
        0,
        &[
            (b"VMLINUZ.;1", nm(0, b"vmlinuz-old")),
            (b"VMLINUZ0.;1", nm(0, b"vmlinuz")),
        ],
        &[],
    );
    let iso = Iso::open(&img[..]).unwrap();
    assert_eq!(iso.lookup("vmlinuz").unwrap().identifier, b"VMLINUZ0.;1");
    assert_eq!(iso.lookup("VMLINUZ").unwrap().identifier, b"VMLINUZ.;1");
}

#[test]
fn rrip_without_the_indicator_names_are_not_read() {
    let mut img = susp_volume(0, &[(b"A.;1", nm(0, b"posix"))], &[]);
    img[18 * SECTOR + 34] = b'X';
    let iso = Iso::open(&img[..]).unwrap();
    assert_eq!(iso.lookup("posix"), Err(Error::NotFound));
    assert!(iso.lookup("a").is_ok());
}

#[test]
fn rrip_bad_names_are_errors() {
    let is_bad = |r: Result<Option<Vec<u8>>, Error>| matches!(r, Err(Error::BadSystemUse(_)));
    for name in [&b""[..], b".", b"..", b"a/b", b"a\0b"] {
        assert!(is_bad(name_of(nm(0, name))), "{name:?}");
    }
    assert!(is_bad(name_of(nm(1, b"never-ends"))));
    assert!(is_bad(name_of(cat(&[nm(1, b"a"), nm(2, b"")]))));
    assert!(is_bad(name_of(sue(*b"NM", &[]))));
    // The length bound holds across entries, which needs a continuation area to reach.
    let mut area = Vec::new();
    for _ in 0..5 {
        area.extend(nm(1, &[b'x'; 250]));
    }
    area.extend(nm(0, b"end"));
    assert!(area.len() > MAX_NAME_BYTES);
    let img = susp_volume(0, &[(b"A.;1", ce(23, 0, area.len() as u32))], &area);
    let iso = Iso::open(&img[..]).unwrap();
    assert_eq!(iso.lookup("nothing"), Err(Error::TooLarge));
}

/// A both-byte-order number (7.3.3).
fn both(v: u32) -> Vec<u8> {
    common::b32(v).to_vec()
}

fn px(numbers: &[u32]) -> Vec<u8> {
    sue(
        *b"PX",
        &numbers.iter().flat_map(|&n| both(n)).collect::<Vec<_>>(),
    )
}

fn attributes_of(su: Vec<u8>) -> Result<Attributes, Error> {
    let img = susp_volume(0, &[(b"A.;1", su)], &[]);
    let iso = Iso::open(&img[..]).unwrap();
    let susp = iso.susp().unwrap().unwrap();
    let rec = iso.read_dir(iso.root()).unwrap().pop().unwrap();
    iso.attributes(susp, &rec)
}

fn link_of(su: Vec<u8>) -> Result<Option<Vec<u8>>, Error> {
    let img = susp_volume(0, &[(b"A.;1", su)], &[]);
    let iso = Iso::open(&img[..]).unwrap();
    let susp = iso.susp().unwrap().unwrap();
    let rec = iso.read_dir(iso.root()).unwrap().pop().unwrap();
    iso.symlink(susp, &rec)
}

#[test]
fn rrip_posix() {
    let full = attributes_of(px(&[0o100_644, 2, 1000, 100, 77])).unwrap();
    let p = full.posix.unwrap();
    assert_eq!(
        (p.mode, p.links, p.uid, p.gid, p.serial),
        (0o100_644, 2, 1000, 100, Some(77))
    );
    // The 36-byte form real images record has no serial number.
    let short = attributes_of(px(&[0o040_755, 3, 0, 0])).unwrap();
    assert_eq!(short.posix.unwrap().serial, None);
    assert_eq!(attributes_of(Vec::new()), Ok(Attributes::default()));
    // A device number, for devices only.
    let pn = sue(*b"PN", &[both(1), both(2)].concat());
    let dev = attributes_of(cat(&[px(&[0o020_600, 1, 0, 0]), pn.clone()])).unwrap();
    assert_eq!(dev.device, Some(0x0000_0001_0000_0002));
    let block = attributes_of(cat(&[px(&[0o060_600, 1, 0, 0]), pn.clone()])).unwrap();
    assert!(block.device.is_some());
    let not = attributes_of(cat(&[px(&[0o100_600, 1, 0, 0]), pn])).unwrap();
    assert_eq!(not.device, None);
}

#[test]
fn rrip_time_stamps() {
    // Modify, access and attribute change, in the order of the flag bits.
    let mut data = vec![0x0E];
    for n in [1u8, 2, 3] {
        data.extend([n; 7]);
    }
    let t = attributes_of(sue(*b"TF", &data)).unwrap().times;
    assert_eq!(t.modification, Some(TimeStamp::Short([1; 7])));
    assert_eq!(t.access, Some(TimeStamp::Short([2; 7])));
    assert_eq!(t.attributes, Some(TimeStamp::Short([3; 7])));
    assert_eq!(
        (t.creation, t.backup, t.expiration, t.effective),
        (None, None, None, None)
    );
    // The long form, and a second entry for other stamps.
    let mut long = vec![0x81];
    long.extend([9; 17]);
    let mut other = vec![0x70];
    other.extend([4; 7]);
    other.extend([5; 7]);
    other.extend([6; 7]);
    let t = attributes_of(cat(&[sue(*b"TF", &long), sue(*b"TF", &other)]))
        .unwrap()
        .times;
    assert_eq!(t.creation, Some(TimeStamp::Long([9; 17])));
    assert_eq!(t.backup, Some(TimeStamp::Short([4; 7])));
    assert_eq!(t.expiration, Some(TimeStamp::Short([5; 7])));
    assert_eq!(t.effective, Some(TimeStamp::Short([6; 7])));
}

#[test]
fn rrip_bad_attributes_are_errors() {
    let is_bad = |r: Result<Attributes, Error>| matches!(r, Err(Error::BadSystemUse(_)));
    let good = px(&[0, 0, 0, 0]);
    assert!(is_bad(attributes_of(cat(&[good.clone(), good]))));
    assert!(is_bad(attributes_of(px(&[0, 0, 0]))));
    let mut halves = px(&[0, 0, 0, 0]);
    halves[4] ^= 1;
    assert_eq!(
        attributes_of(halves),
        Err(Error::BothByteOrder("system use number"))
    );
    assert!(is_bad(attributes_of(sue(*b"PN", &[0; 8]))));
    assert!(is_bad(attributes_of(sue(*b"TF", &[]))));
    assert!(is_bad(attributes_of(sue(*b"TF", &[0x02, 1, 2, 3]))));
    let mut once = vec![0x02];
    once.extend([1; 7]);
    assert!(is_bad(attributes_of(cat(&[
        sue(*b"TF", &once),
        sue(*b"TF", &once)
    ]))));
}

/// An `SL` entry from (component flags, content) records.
fn sl(flags: u8, parts: &[(u8, &[u8])]) -> Vec<u8> {
    let mut d = vec![flags];
    for (f, c) in parts {
        d.push(*f);
        d.push(c.len() as u8);
        d.extend_from_slice(c);
    }
    sue(*b"SL", &d)
}

#[test]
fn rrip_symlink() {
    let to = |su| link_of(su).map(|t| t.map(|t| String::from_utf8(t).unwrap()));
    let is = |s: &str| Ok(Some(s.to_string()));
    assert_eq!(to(sl(0, &[(0, b"usr"), (0, b"bin")])), is("usr/bin"));
    assert_eq!(to(sl(0, &[(8, b""), (0, b"etc")])), is("/etc"));
    assert_eq!(to(sl(0, &[(8, b"")])), is("/"));
    assert_eq!(to(sl(0, &[(4, b""), (2, b""), (0, b"x")])), is(".././x"));
    // A component in two records, and a link in two entries.
    assert_eq!(to(sl(0, &[(1, b"vm"), (0, b"linuz")])), is("vmlinuz"));
    assert_eq!(
        to(cat(&[
            sl(1, &[(0, b"a"), (1, b"lo")]),
            sl(0, &[(0, b"ng")])
        ])),
        is("a/long")
    );
    // An entry after the chain ended is not appended.
    assert_eq!(
        to(cat(&[sl(0, &[(0, b"one")]), sl(0, &[(0, b"two")])])),
        is("one")
    );
    assert_eq!(to(Vec::new()), Ok(None));
    // Only a symbolic link has a target.
    let link = sl(0, &[(0, b"t")]);
    assert_eq!(
        to(cat(&[px(&[0o100_644, 1, 0, 0]), link.clone()])),
        Ok(None)
    );
    assert_eq!(to(cat(&[px(&[0o120_777, 1, 0, 0]), link])), is("t"));
    // `lookup` returns the link and does not follow it.
    let su = cat(&[nm(0, b"link"), sl(0, &[(0, b"README.TXT")])]);
    let img = susp_volume(0, &[(b"L.;1", su)], &[]);
    let iso = Iso::open(&img[..]).unwrap();
    assert_eq!(iso.lookup("link").unwrap().identifier, b"L.;1");
}

#[test]
fn rrip_bad_links_are_errors() {
    let is_bad = |su| matches!(link_of(su), Err(Error::BadSystemUse(_)));
    assert!(is_bad(sl(1, &[(0, b"a")])));
    assert!(is_bad(sl(0, &[(1, b"a")])));
    assert!(is_bad(sl(0, &[(0, b"a"), (8, b"")])));
    assert!(is_bad(sl(0, &[(2, b"x")])));
    assert!(is_bad(sl(0, &[(6, b"")])));
    assert!(is_bad(sl(0, &[(0x10, b"")])));
    assert!(is_bad(sl(0, &[(1, b"a"), (4, b"")])));
    assert!(is_bad(sl(0, &[(0, b"a/b")])));
    assert!(is_bad(sl(0, &[(0, b"a\0")])));
    assert!(is_bad(sl(0, &[(0, b"")])));
    assert!(is_bad(sue(*b"SL", &[])));
    assert!(is_bad(sue(*b"SL", &[0, 0, 5, b'a'])));
    assert!(is_bad(sue(*b"SL", &[0, 0, 1, b'a', 0])));
}

#[test]
fn rrip_a_link_target_is_bounded() {
    // Long components in a continuation area over the kernel blocks, enough to pass the cap.
    let name = [b'x'; 240];
    let mut area = Vec::new();
    for _ in 0..18 {
        area.extend(sl(1, &[(0, &name[..])]));
    }
    area.extend(sl(0, &[(0, b"end")]));
    assert!(area.len() < 3 * SECTOR && 18 * name.len() > MAX_LINK_BYTES);
    let su = ce(21, 0, area.len() as u32);
    let mut img = susp_volume(0, &[(b"A.;1", su)], &[]);
    img[21 * SECTOR..21 * SECTOR + area.len()].copy_from_slice(&area);
    let iso = Iso::open(&img[..]).unwrap();
    let susp = iso.susp().unwrap().unwrap();
    let rec = iso.read_dir(iso.root()).unwrap().pop().unwrap();
    assert_eq!(iso.symlink(susp, &rec), Err(Error::TooLarge));
}

/// The root holds `DEEP` as a placeholder with `CL`, and `MOVED` with `RE`; block 19 is the moved
/// directory, whose `..` has `PL`. A good volume has `cl` 19 and `pl` 18, the root.
fn relocated_volume(cl: u32, pl: u32) -> Vec<u8> {
    let mut img = volume();
    let placeholder = cat(&[nm(0, b"deep"), sue(*b"CL", &both(cl))]);
    let root = common::dir_extent(&[
        common::rec_with(18, 2048, 2, &[0], 0, &sp(0)),
        common::rec(18, 2048, 2, &[1]),
        common::rec_with(0, 0, 0, b"DEEP.;1", 0, &placeholder),
        common::rec_with(19, 2048, 2, b"MOVED", 0, &sue(*b"RE", &[])),
    ]);
    img[18 * SECTOR..19 * SECTOR].copy_from_slice(&root);
    let moved = common::dir_extent(&[
        common::rec_with(19, 2048, 2, &[0], 0, &px(&[0o040_700, 2, 5, 6])),
        common::rec_with(18, 2048, 2, &[1], 0, &sue(*b"PL", &both(pl))),
        common::rec_with(20, 6, 0, b"IN.;1", 0, &nm(0, b"inside")),
    ]);
    img[19 * SECTOR..20 * SECTOR].copy_from_slice(&moved);
    img
}

#[test]
fn rrip_relocation() {
    let img = relocated_volume(19, 18);
    let iso = Iso::open(&img[..]).unwrap();
    let susp = iso.susp().unwrap().unwrap();
    let listed = iso.rock_ridge_dir(susp, iso.root()).unwrap();
    assert_eq!(listed.len(), 1, "the RE record is hidden");
    assert_eq!(listed[0].name.as_deref(), Some(&b"deep"[..]));
    assert!(listed[0].record.is_directory());
    assert_eq!(listed[0].record.identifier, b"DEEP.;1");
    assert_eq!(listed[0].record.extent, 19);
    let attributes = iso.attributes(susp, &listed[0].record).unwrap();
    assert_eq!(attributes.posix.unwrap().uid, 5);
    let file = iso.lookup("deep/inside").unwrap();
    assert_eq!(iso.read_file(&file, 64).unwrap(), common::README);
    // The ISO name of the placeholder leads there too; the moved-to name does not.
    assert_eq!(iso.lookup("deep.;1/inside").unwrap(), file);
    assert_eq!(iso.lookup("MOVED"), Err(Error::NotFound));
}

#[test]
fn rrip_bad_relocations_are_errors() {
    let list = |img: Vec<u8>| {
        let iso = Iso::open(&img[..]).unwrap();
        let susp = iso.susp().unwrap().unwrap();
        iso.rock_ridge_dir(susp, iso.root()).map(|l| l.len())
    };
    let is_bad = |r: Result<usize, Error>| matches!(r, Err(Error::BadSystemUse(_)));
    // Another original parent; the root; a block outside the volume; not a directory.
    assert!(is_bad(list(relocated_volume(19, 20))));
    assert!(is_bad(list(relocated_volume(18, 18))));
    assert_eq!(list(relocated_volume(24, 18)), Err(Error::OutOfVolume));
    assert!(list(relocated_volume(20, 18)).is_err());
    // The target's `.` must name itself.
    let mut img = relocated_volume(19, 18);
    img[19 * SECTOR + 2..19 * SECTOR + 10].copy_from_slice(&common::b32(18));
    assert!(is_bad(list(img)));
}

#[test]
fn rrip_the_root_takes_its_attributes_from_its_dot_record() {
    let mut img = volume();
    let su = cat(&[sp(0), px(&[0o040_755, 2, 8, 9])]);
    let root = common::dir_extent(&[common::rec_with(18, 2048, 2, &[0], 0, &su)]);
    img[18 * SECTOR..19 * SECTOR].copy_from_slice(&root);
    let iso = Iso::open(&img[..]).unwrap();
    let susp = iso.susp().unwrap().unwrap();
    let attributes = iso.attributes(susp, iso.root()).unwrap();
    assert_eq!(attributes.posix.unwrap().uid, 8);
}

#[test]
fn rrip_only_version_1_name_entries_are_read() {
    for version in [0u8, 2] {
        let mut su = nm(0, b"posix");
        su[3] = version;
        assert_eq!(name_of(su), Ok(None), "{version}");
    }
}

#[test]
fn susp_one_area_over_the_bound_is_refused() {
    let mut chain = Vec::new();
    for i in 1..=MAX_CONTINUATIONS {
        chain.extend(ce(23, (28 * i) as u32, 28));
    }
    chain.extend(sue(*b"CC", &[0; 24]));
    assert_eq!(entries_of(0, ce(23, 0, 28), &chain), Err(Error::TooLarge));
}

#[test]
fn rrip_the_dot_records_have_no_alternate_name() {
    let mut img = susp_volume(0, &[], &[]);
    let root = common::dir_extent(&[
        common::rec_with(18, 2048, 2, &[0], 0, &cat(&[sp(5), nm(0, b"x")])),
        common::rec_with(18, 2048, 2, &[1], 0, &cat(&[vec![0; 5], nm(0, b"y")])),
    ]);
    img[18 * SECTOR..19 * SECTOR].copy_from_slice(&root);
    let iso = Iso::open(&img[..]).unwrap();
    let susp = iso.susp().unwrap().unwrap();
    let records = iso.read_dir(iso.root()).unwrap();
    for r in &records {
        assert_eq!(iso.alternate_name(susp, r), Ok(None));
    }
    // The root's `.` is not skipped: its entries start at `SP`, whatever the skip count.
    let e = iso.system_use_entries(susp, &records[0]).unwrap();
    assert_eq!(e[0].signature, *b"SP");
}

#[test]
fn rrip_lookup_stops_at_the_first_posix_match() {
    let img = susp_volume(
        0,
        &[(b"A.;1", nm(0, b"first")), (b"B.;1", nm(0, b"a/b"))],
        &[],
    );
    let iso = Iso::open(&img[..]).unwrap();
    assert_eq!(iso.lookup("first").unwrap().identifier, b"A.;1");
    assert!(iso.lookup("second").is_err());
}

#[test]
fn rrip_entries_of_the_wrong_shape_are_refused_or_ignored() {
    // Another version of an entry is not this entry.
    let mut other = px(&[1, 1, 1, 1]);
    other[3] = 2;
    assert_eq!(attributes_of(other), Ok(Attributes::default()));
    // Longer than any defined `PX` or `PN`.
    let is_bad = |r: Result<Attributes, Error>| matches!(r, Err(Error::BadSystemUse(_)));
    assert!(is_bad(attributes_of(px(&[0; 6]))));
    let pn = sue(*b"PN", &[both(1), both(2), both(3)].concat());
    assert!(is_bad(attributes_of(pn)));
    // Two of the exclusive component flags at once.
    let link = sl(0, &[(3, b""), (0, b"a")]);
    assert!(matches!(link_of(link), Err(Error::BadSystemUse(_))));
}

/// The root holds a plain directory `SUB` (block 19) with a `CL` pointing at `target`. The `..` of `SUB`
/// and of the root both carry `PL` = 19, so only the rule about where a `CL` may point refuses it.
fn child_link_from_a_subdirectory(target: u32) -> Result<usize, Error> {
    let mut img = volume();
    let back = sue(*b"PL", &both(19));
    let root = common::dir_extent(&[
        common::rec_with(18, 2048, 2, &[0], 0, &sp(0)),
        common::rec_with(18, 2048, 2, &[1], 0, &back),
        common::rec(19, 2048, 2, b"SUB"),
    ]);
    img[18 * SECTOR..19 * SECTOR].copy_from_slice(&root);
    let sub = common::dir_extent(&[
        common::rec(19, 2048, 2, &[0]),
        common::rec_with(18, 2048, 2, &[1], 0, &back),
        common::rec_with(0, 0, 0, b"UP.;1", 0, &sue(*b"CL", &both(target))),
    ]);
    img[19 * SECTOR..20 * SECTOR].copy_from_slice(&sub);
    let iso = Iso::open(&img[..]).unwrap();
    let susp = iso.susp().unwrap().unwrap();
    let dir = iso.read_dir(iso.root()).unwrap().remove(2);
    iso.rock_ridge_dir(susp, &dir).map(|l| l.len())
}

#[test]
fn rrip_a_child_link_to_the_root_or_to_its_own_directory_is_refused() {
    for target in [18, 19] {
        let got = child_link_from_a_subdirectory(target);
        assert!(
            matches!(got, Err(Error::BadSystemUse(_))),
            "{target} {got:?}"
        );
    }
}

#[test]
fn rrip_a_child_link_target_must_begin_like_a_directory() {
    let list = |edit: &dyn Fn(&mut [u8])| {
        let mut img = relocated_volume(19, 18);
        edit(&mut img[19 * SECTOR..20 * SECTOR]);
        let iso = Iso::open(&img[..]).unwrap();
        let susp = iso.susp().unwrap().unwrap();
        iso.rock_ridge_dir(susp, iso.root()).map(|l| l.len())
    };
    assert_eq!(list(&|_| {}), Ok(1));
    let is_bad = |r: Result<usize, Error>| matches!(r, Err(Error::BadSystemUse(_)));
    // The first record is not `.`, or not a directory; the second is not `..`.
    assert!(is_bad(list(&|d| d[33] = b'A')));
    assert!(is_bad(list(&|d| d[25] = 0)));
    assert!(is_bad(list(&|d| {
        let at = usize::from(d[0]) + 33;
        d[at] = b'A';
    })));
}
