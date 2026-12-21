//! Stubs for the open rows of `ROADMAP.md` named here; each is filled in when its row is built, never deleted.

#![allow(clippy::cast_possible_truncation)]

mod common;

use common::{SECTOR, multi_volume, nm, sp, volume};
use isokit::{
    ByteSource, CharacterSet, DateTime, Error, IdentifierField, Iso, PathTableOccurrence,
    SYSTEM_AREA_BYTES, SYSTEM_AREA_SECTORS, TextField, TimeStamp,
};

#[test]
fn file_multi_extent() {
    let (img, want) = multi_volume([&[], &[], &[]]);
    let iso = Iso::open(&img[..]).unwrap();
    let names: Vec<_> = iso
        .read_dir(iso.root())
        .unwrap()
        .into_iter()
        .filter(|r| !r.is_self() && !r.is_parent())
        .map(|r| (r.identifier.clone(), r.size(), r.further_sections.len()))
        .collect();
    assert_eq!(
        names,
        [
            (b"BIG.;1".to_vec(), 3052, 2),
            (b"README.TXT;1".to_vec(), 6, 0)
        ]
    );
    let f = iso.lookup("BIG").unwrap();
    assert_eq!(iso.read_file(&f, 3052).unwrap(), want);
    assert_eq!(iso.read_file(&f, 3051), Err(Error::TooLarge));
    // Reads that start and end anywhere, across both seams.
    for (offset, len) in [
        (0, 1),
        (2000, 100),
        (2047, 2),
        (2048, 100),
        (2100, 952),
        (3051, 9),
    ] {
        let mut buf = vec![0u8; len];
        let n = iso.read_file_at(&f, offset as u64, &mut buf).unwrap();
        assert_eq!(n, len.min(want.len() - offset), "{offset} {len}");
        assert_eq!(buf[..n], want[offset..offset + n], "{offset} {len}");
    }
    assert_eq!(iso.read_file_at(&f, 3052, &mut [0; 4]), Ok(0));
}

/// The root of [`multi_volume`] with the flags or the identifier of one record changed.
fn damaged(record: usize, edit: impl Fn(&mut [u8])) -> Result<usize, Error> {
    let (mut img, _) = multi_volume([&[], &[], &[]]);
    let mut at = 18 * SECTOR;
    for _ in 0..record {
        at += usize::from(img[at]);
    }
    let end = at + usize::from(img[at]);
    edit(&mut img[at..end]);
    let iso = Iso::open(&img[..]).unwrap();
    iso.read_dir(iso.root()).map(|r| r.len())
}

#[test]
fn file_multi_extent_records_must_end_in_a_final_record_of_the_same_file() {
    let bad = |r: Result<usize, Error>| matches!(r, Err(Error::BadRecord(_)));
    assert_eq!(damaged(2, |_| {}), Ok(4));
    // The next record is another file, a directory, or an associated file.
    assert!(bad(damaged(3, |r| r[33] = b'C')));
    assert!(bad(damaged(3, |r| r[25] = 0x02)));
    assert!(bad(damaged(3, |r| r[25] = 0x84)));
    // The directory ends before the final record: the last record still says "more".
    assert!(bad(damaged(5, |r| r[25] = 0x80)));
    assert!(bad(damaged(2, |r| r[25] = 0x82)));
    // A directory is one section.
    assert!(bad(damaged(1, |r| r[25] = 0x82)));
}

#[test]
fn file_multi_extent_every_section_is_checked() {
    let (mut img, _) = multi_volume([&[], &[], &[]]);
    let iso = Iso::open(&img[..]).unwrap();
    let good = iso.lookup("BIG").unwrap();
    let read = |f: &isokit::DirRecord| iso.read_file_at(f, 0, &mut [0; 1]);
    // The last section is checked even by a read that does not reach it.
    let mut f = good.clone();
    f.further_sections[1].extent = 24;
    assert_eq!(read(&f), Err(Error::OutOfVolume));
    let mut f = good.clone();
    f.further_sections[1].volume_sequence_number = 2;
    assert!(matches!(read(&f), Err(Error::BadRecord(_))));
    let mut f = good.clone();
    f.further_sections[0].interleave_gap = 1;
    assert_eq!(read(&f), Err(Error::Interleaved));
    let mut f = good.clone();
    f.further_sections[0].file_unit_size = 1;
    assert_eq!(read(&f), Err(Error::Interleaved));
    // A source cut inside a later section.
    img.truncate(23 * SECTOR + 10);
    let iso = Iso::open(&img[..]).unwrap();
    assert_eq!(iso.read_file(&good, 1 << 20), Err(Error::Truncated));
}

#[test]
fn file_multi_extent_takes_the_name_from_the_last_record() {
    // SUSP 4: the entries of the last extent's record apply to the whole file.
    let dot = sp(0);
    let (first, last) = (nm(0, b"first"), nm(0, b"last"));
    let (mut img, want) = multi_volume([&first, &[], &last]);
    let root = common::dir_extent(&[
        common::rec_with(18, 2048, 2, &[0], 0, &dot),
        common::rec(18, 2048, 2, &[1]),
        common::rec_with(22, 2048, 0x80, b"BIG.;1", 0, &first),
        common::rec(21, 100, 0x80, b"BIG.;1"),
        common::rec_with(22, 904, 0, b"BIG.;1", 1, &last),
    ]);
    img[18 * SECTOR..19 * SECTOR].copy_from_slice(&root);
    let iso = Iso::open(&img[..]).unwrap();
    assert_eq!(iso.lookup("first"), Err(Error::NotFound));
    let f = iso.lookup("last").unwrap();
    assert_eq!(iso.read_file(&f, 1 << 20).unwrap(), want);
}

/// [`common::volume`] with `bytes` written into its primary volume descriptor at 1-based byte position `bp`.
fn volume_with(bp: usize, bytes: &[u8]) -> Vec<u8> {
    let mut img = volume();
    let at = 16 * SECTOR + bp - 1;
    img[at..at + bytes.len()].copy_from_slice(bytes);
    img
}

#[allow(clippy::too_many_arguments)]
fn dt(y: u16, mo: u8, d: u8, h: u8, mi: u8, s: u8, hs: u8, off: i8) -> DateTime {
    DateTime {
        year: y,
        month: mo,
        day: d,
        hour: h,
        minute: mi,
        second: s,
        hundredths: hs,
        gmt_offset: off,
    }
}

/// A 17-byte date and time of Table 5 written at 1-based byte position `bp` of the descriptor.
fn put_date(img: &mut [u8], bp: usize, digits: &[u8; 16], offset: u8) {
    let at = 16 * SECTOR + bp - 1;
    img[at..at + 16].copy_from_slice(digits);
    img[at + 16] = offset;
}

#[test]
fn vd_datetime() {
    // Table 5: sixteen digits and one signed byte; BP 814, 831, 848 and 865 of the descriptor.
    let mut img = volume();
    put_date(&mut img, 814, b"1999123123595999", 0xF4); // -12 quarters: three hours west
    put_date(&mut img, 831, b"2024022912304567", 52);
    put_date(&mut img, 848, b"0001010100000000", 0xD0); // -48
    put_date(&mut img, 865, b"9999123123595999", 1);
    let iso = Iso::open(&img[..]).unwrap();
    let p = iso.primary();
    assert_eq!(&p.creation_date[..16], b"1999123123595999");
    assert_eq!(p.creation_date[16], 0xF4);
    let c = p.creation_time().unwrap().unwrap();
    assert_eq!(c, dt(1999, 12, 31, 23, 59, 59, 99, -12));
    assert_eq!(c.offset_minutes(), -180);
    let m = p.modification_time().unwrap().unwrap();
    assert_eq!(m, dt(2024, 2, 29, 12, 30, 45, 67, 52));
    assert_eq!(m.offset_minutes(), 780);
    let e = p.expiration_time().unwrap().unwrap();
    assert_eq!(e, dt(1, 1, 1, 0, 0, 0, 0, -48));
    assert_eq!(e.offset_minutes(), -720);
    assert_eq!(
        p.effective_time().unwrap().unwrap(),
        dt(9999, 12, 31, 23, 59, 59, 99, 1)
    );
}

#[test]
fn vd_datetime_not_specified() {
    // Sixteen ASCII zeros and a zero byte; the 7-byte form of seven zero bytes.
    let mut img = volume();
    put_date(&mut img, 848, b"0000000000000000", 0);
    let iso = Iso::open(&img[..]).unwrap();
    assert_eq!(iso.primary().expiration_time(), Ok(None));
    assert_eq!(DateTime::from_recording_bytes(&[0; 7]), Ok(None));
    // Zero digits with a non-zero offset are not "not specified": the year is zero.
    let mut raw = *b"00000000000000000";
    raw[16] = 4;
    assert_eq!(
        DateTime::from_volume_bytes(&raw),
        Err(Error::BadDateTime("year"))
    );
    // Seven bytes with only the offset set are not "not specified" either (month 0).
    assert_eq!(
        DateTime::from_recording_bytes(&[0, 0, 0, 0, 0, 0, 4]),
        Err(Error::BadDateTime("month"))
    );
    // The all-NUL 17 bytes of a builder that wrote no date are not digits: a named error, not a panic.
    assert_eq!(
        Iso::open(&volume()[..]).unwrap().primary().creation_time(),
        Err(Error::BadDateTime("not a digit"))
    );
}

#[test]
fn vd_datetime_recording_date() {
    // Table 9: years since 1900, month, day, hour, minute, second, offset.
    assert_eq!(
        DateTime::from_recording_bytes(&[126, 12, 5, 1, 2, 3, 0]).unwrap(),
        Some(dt(2026, 12, 5, 1, 2, 3, 0, 0))
    );
    assert_eq!(
        DateTime::from_recording_bytes(&[0, 1, 1, 0, 0, 0, 0]).unwrap(),
        Some(dt(1900, 1, 1, 0, 0, 0, 0, 0))
    );
    assert_eq!(
        DateTime::from_recording_bytes(&[255, 12, 31, 23, 59, 59, 52]).unwrap(),
        Some(dt(2155, 12, 31, 23, 59, 59, 0, 52))
    );
    assert_eq!(
        DateTime::from_recording_bytes(&[70, 1, 1, 0, 0, 0, 0xD0]).unwrap(),
        Some(dt(1970, 1, 1, 0, 0, 0, 0, -48))
    );
    // On the directory record: the builder records 126 12 5 1 2 3 0.
    let img = volume();
    let iso = Iso::open(&img[..]).unwrap();
    assert_eq!(
        iso.root().recording_time().unwrap(),
        Some(dt(2026, 12, 5, 1, 2, 3, 0, 0))
    );
    let f = iso.lookup("README.TXT").unwrap();
    assert_eq!(f.recorded, [126, 12, 5, 1, 2, 3, 0]);
    assert_eq!(f.recording_time().unwrap().unwrap().year, 2026);
}

#[test]
#[allow(clippy::too_many_lines)]
fn vd_datetime_out_of_range_fields_are_named_errors() {
    let base = *b"2024022912304567\x00";
    let set = |at: usize, text: &[u8]| {
        let mut r = base;
        r[at..at + text.len()].copy_from_slice(text);
        r
    };
    let bad = |r: [u8; 17], what: &str| {
        let want = match what {
            "year" => Error::BadDateTime("year"),
            "month" => Error::BadDateTime("month"),
            "day" => Error::BadDateTime("day"),
            "hour" => Error::BadDateTime("hour"),
            "minute" => Error::BadDateTime("minute"),
            "second" => Error::BadDateTime("second"),
            "offset" => Error::BadDateTime("offset from GMT"),
            _ => Error::BadDateTime("not a digit"),
        };
        assert_eq!(DateTime::from_volume_bytes(&r), Err(want), "{what}");
    };
    bad(set(0, b"0000"), "year");
    bad(set(4, b"00"), "month");
    bad(set(4, b"13"), "month");
    bad(set(6, b"00"), "day");
    bad(set(6, b"32"), "day");
    bad(set(8, b"24"), "hour");
    bad(set(10, b"60"), "minute");
    bad(set(12, b"60"), "second");
    let mut r = base;
    r[16] = 53;
    bad(r, "offset");
    r[16] = 0xCF; // -49
    bad(r, "offset");
    r[16] = 0x80;
    bad(r, "offset");
    for at in 0..16 {
        let mut r = base;
        r[at] = b'x';
        bad(r, "digit");
        r[at] = b'0' - 1;
        bad(r, "digit");
        r[at] = b'9' + 1;
        bad(r, "digit");
    }
    // The edges are accepted.
    for (at, text) in [
        (4, &b"01"[..]),
        (4, b"12"),
        (6, b"01"),
        (6, b"31"),
        (8, b"00"),
        (8, b"23"),
        (10, b"00"),
        (10, b"59"),
        (12, b"00"),
        (12, b"59"),
        (14, b"00"),
        (14, b"99"),
    ] {
        assert!(
            DateTime::from_volume_bytes(&set(at, text))
                .unwrap()
                .is_some()
        );
    }
    for off in [0xD0u8, 52] {
        let mut r = base;
        r[16] = off;
        assert!(DateTime::from_volume_bytes(&r).unwrap().is_some());
    }
    // The 7-byte form.
    let ok = [100u8, 6, 15, 12, 30, 30, 4];
    for (at, v, what) in [
        (1, 0u8, "month"),
        (1, 13, "month"),
        (2, 0, "day"),
        (2, 32, "day"),
        (3, 24, "hour"),
        (4, 60, "minute"),
        (5, 60, "second"),
        (6, 53, "offset from GMT"),
        (6, 0xCF, "offset from GMT"),
    ] {
        let mut r = ok;
        r[at] = v;
        assert_eq!(
            DateTime::from_recording_bytes(&r),
            Err(Error::BadDateTime(what)),
            "{at} {v}"
        );
    }
    for (at, v) in [
        (1, 1u8),
        (1, 12),
        (2, 1),
        (2, 31),
        (3, 0),
        (3, 23),
        (4, 0),
        (4, 59),
        (5, 0),
        (5, 59),
        (6, 52),
        (6, 0xD0),
    ] {
        let mut r = ok;
        r[at] = v;
        assert!(
            DateTime::from_recording_bytes(&r).unwrap().is_some(),
            "{at} {v}"
        );
    }
    // A bad date is not a bad volume: the volume still opens and the raw bytes are there.
    let mut img = volume();
    put_date(&mut img, 814, b"2024130100000000", 0);
    let iso = Iso::open(&img[..]).unwrap();
    assert_eq!(
        iso.primary().creation_time(),
        Err(Error::BadDateTime("month"))
    );
    assert_eq!(&iso.primary().creation_date, b"2024130100000000\0");
}

#[test]
fn vd_datetime_rock_ridge_time_stamps_decode() {
    let long = TimeStamp::Long(*b"2024022912304567\x08");
    assert_eq!(
        long.decode().unwrap().unwrap(),
        dt(2024, 2, 29, 12, 30, 45, 67, 8)
    );
    let short = TimeStamp::Short([124, 2, 29, 12, 30, 45, 0xFC]);
    assert_eq!(
        short.decode().unwrap().unwrap(),
        dt(2024, 2, 29, 12, 30, 45, 0, -4)
    );
    assert_eq!(TimeStamp::Short([0; 7]).decode(), Ok(None));
    assert_eq!(TimeStamp::Long(*b"0000000000000000\0").decode(), Ok(None));
    assert_eq!(
        TimeStamp::Short([124, 13, 1, 0, 0, 0, 0]).decode(),
        Err(Error::BadDateTime("month"))
    );
    assert_eq!(
        TimeStamp::Long(*b"2024ab0100000000\x00").decode(),
        Err(Error::BadDateTime("not a digit"))
    );
}

fn field(bp: usize, len: usize, text: &[u8]) -> Vec<u8> {
    let mut img = volume_with(bp, &vec![b' '; len]);
    let at = 16 * SECTOR + bp - 1;
    img[at..at + text.len()].copy_from_slice(text);
    img
}

#[test]
fn vd_text_fields() {
    // Table 4 positions: system 9, volume 41, volume set 191, publisher 319, preparer 447, application 575,
    // copyright 703, abstract 740, bibliographic 777.
    let mut img = volume();
    for (bp, len, text) in [
        (191usize, 128usize, &b"SET_1"[..]),
        (319, 128, b"PUBLISHER 1"),
        (447, 128, b"PREPARER (C) 2026"),
        (575, 128, b"APP-2"),
        (703, 37, b"COPYING.TXT;1"),
        (740, 37, b"ABSTRACT.;1"),
        (777, 37, b"BIBLIO.TXT;1"),
    ] {
        let at = 16 * SECTOR + bp - 1;
        img[at..at + len].fill(b' ');
        img[at..at + text.len()].copy_from_slice(text);
    }
    let iso = Iso::open(&img[..]).unwrap();
    let p = iso.primary();
    for (which, want, len) in [
        (IdentifierField::System, &b"LINUX"[..], 32),
        (IdentifierField::Volume, b"ISOKIT_T", 32),
        (IdentifierField::VolumeSet, b"SET_1", 128),
        (IdentifierField::Publisher, b"PUBLISHER 1", 128),
        (IdentifierField::DataPreparer, b"PREPARER (C) 2026", 128),
        (IdentifierField::Application, b"APP-2", 128),
        (IdentifierField::Copyright, b"COPYING.TXT;1", 37),
        (IdentifierField::Abstract, b"ABSTRACT.;1", 37),
        (IdentifierField::Bibliographic, b"BIBLIO.TXT;1", 37),
    ] {
        let f = p.text(which);
        assert_eq!(f.raw().len(), len, "{which:?}");
        assert_eq!(f.trimmed(), want, "{which:?}");
        assert!(!f.is_unspecified());
        assert_eq!(f.validated(), Ok(want), "{which:?}");
    }
    assert_eq!(p.volume_set_id.len(), 128);
}

#[test]
fn vd_text_fields_all_filler_is_unspecified() {
    let img = volume();
    let iso = Iso::open(&img[..]).unwrap();
    for which in [
        IdentifierField::VolumeSet,
        IdentifierField::Publisher,
        IdentifierField::DataPreparer,
        IdentifierField::Application,
    ] {
        // The builder leaves these as NULs: not filler, so not "unspecified" and not valid text.
        assert!(!iso.primary().text(which).is_unspecified());
    }
    let img = field(319, 128, b"");
    let iso = Iso::open(&img[..]).unwrap();
    let f = iso.primary().text(IdentifierField::Publisher);
    assert!(f.is_unspecified());
    assert_eq!(f.trimmed(), b"");
    assert_eq!(f.validated(), Ok(&b""[..]));
    assert_eq!(f.file_identifier(), None);
    assert_eq!(TextField::new(b"", CharacterSet::A).trimmed(), b"");
    assert!(TextField::new(b"    ", CharacterSet::D).is_unspecified());
}

#[test]
fn vd_text_fields_trim_only_trailing_filler() {
    let f = TextField::new(b"  A  B  ", CharacterSet::A);
    assert_eq!(f.trimmed(), b"  A  B");
    assert_eq!(f.raw(), b"  A  B  ");
    // Other bytes at the end are not filler.
    let f = TextField::new(b"AB\0\0", CharacterSet::A);
    assert_eq!(f.trimmed(), b"AB\0\0");
    assert_eq!(f.validated(), Err(Error::BadCharacter { position: 2 }));
    assert_eq!(TextField::new(b"A", CharacterSet::A).trimmed(), b"A");
    assert_eq!(TextField::new(b" ", CharacterSet::A).trimmed(), b"");
}

#[test]
fn vd_text_fields_character_sets() {
    // 8.4.1: d-characters are 0-9, A-Z and low line.
    let d: Vec<u8> = (0..=255u8)
        .filter(|&b| CharacterSet::D.contains(b))
        .collect();
    let want: Vec<u8> = (b'0'..=b'9').chain(b'A'..=b'Z').chain(*b"_").collect();
    assert_eq!(d, want);
    assert_eq!(d.len(), 37);
    // a-characters are the 57 of 2/0 to 2/2, 2/5 to 2/15, 3/0 to 3/15, 4/1 to 5/10 and 5/15.
    let a: Vec<u8> = (0..=255u8)
        .filter(|&b| CharacterSet::A.contains(b))
        .collect();
    assert_eq!(a.len(), 57);
    let mut want: Vec<u8> = vec![0x20, 0x21, 0x22];
    want.extend(0x25..=0x3F);
    want.extend(0x41..=0x5A);
    want.push(0x5F);
    assert_eq!(a, want);
    for b in [
        b'#', b'$', b'@', b'a', b'z', b'`', b'{', 0x7F, 0x00, 0x80, 0xFF,
    ] {
        assert!(!CharacterSet::A.contains(b), "{b:#x}");
    }
    // The file identifiers add exactly separator 1 and separator 2.
    let s: Vec<u8> = (0..=255u8)
        .filter(|&b| CharacterSet::DWithSeparators.contains(b))
        .collect();
    assert_eq!(s.len(), 39);
    assert!(s.contains(&b'.') && s.contains(&b';'));
    assert!(!CharacterSet::D.contains(b'.') && !CharacterSet::D.contains(b';'));
    assert!(!CharacterSet::DWithSeparators.contains(b' '));
    // Table 4 assigns the sets.
    for (which, set) in [
        (IdentifierField::System, CharacterSet::A),
        (IdentifierField::Volume, CharacterSet::D),
        (IdentifierField::VolumeSet, CharacterSet::D),
        (IdentifierField::Publisher, CharacterSet::A),
        (IdentifierField::DataPreparer, CharacterSet::A),
        (IdentifierField::Application, CharacterSet::A),
        (IdentifierField::Copyright, CharacterSet::DWithSeparators),
        (IdentifierField::Abstract, CharacterSet::DWithSeparators),
        (
            IdentifierField::Bibliographic,
            CharacterSet::DWithSeparators,
        ),
    ] {
        assert_eq!(which.character_set(), set, "{which:?}");
    }
}

#[test]
fn vd_text_fields_a_character_outside_the_set_is_rejected_only_when_asked() {
    // A lower-case volume identifier is common on real images: readable, and refused only by validated().
    let img = field(41, 32, b"My Disc");
    let iso = Iso::open(&img[..]).unwrap();
    let f = iso.primary().text(IdentifierField::Volume);
    assert_eq!(f.trimmed(), b"My Disc");
    assert_eq!(f.validated(), Err(Error::BadCharacter { position: 1 }));
    // A space inside a d-field is outside the set; a trailing one is filler.
    assert_eq!(
        TextField::new(b"AB CD", CharacterSet::D).validated(),
        Err(Error::BadCharacter { position: 2 })
    );
    assert_eq!(
        TextField::new(b"AB  ", CharacterSet::D).validated(),
        Ok(&b"AB"[..])
    );
    // a-characters take the space and the punctuation of 2/0 to 2/2 and 2/5 to 2/15.
    assert_eq!(
        TextField::new(b"A B!\"%&'()*+,-./09:;<=>?_", CharacterSet::A).validated(),
        Ok(&b"A B!\"%&'()*+,-./09:;<=>?_"[..])
    );
    assert_eq!(
        TextField::new(b"A#", CharacterSet::A).validated(),
        Err(Error::BadCharacter { position: 1 })
    );
    // The position is the first bad byte, and only the text, not the filler, is looked at.
    assert_eq!(
        TextField::new(b"ABc\xFF  ", CharacterSet::A).validated(),
        Err(Error::BadCharacter { position: 2 })
    );
    assert_eq!(
        TextField::new(b"README.TXT;1", CharacterSet::DWithSeparators).validated(),
        Ok(&b"README.TXT;1"[..])
    );
    assert_eq!(
        TextField::new(b"README.TXT;1", CharacterSet::D).validated(),
        Err(Error::BadCharacter { position: 6 })
    );
}

#[test]
fn vd_text_fields_a_file_reference_in_publisher_preparer_and_application() {
    // 9.4.21 to 9.4.23: a first byte of 5F makes the rest a file identifier.
    let mut img = field(319, 128, b"_PUBL.TXT;1");
    for (bp, text) in [(447usize, &b"_PREP.TXT;1"[..]), (575, b"_APP.TXT;1")] {
        let at = 16 * SECTOR + bp - 1;
        img[at..at + 128].fill(b' ');
        img[at..at + text.len()].copy_from_slice(text);
    }
    let iso = Iso::open(&img[..]).unwrap();
    let p = iso.primary();
    assert_eq!(
        p.text(IdentifierField::Publisher).file_identifier(),
        Some(&b"PUBL.TXT;1"[..])
    );
    assert_eq!(
        p.text(IdentifierField::DataPreparer).file_identifier(),
        Some(&b"PREP.TXT;1"[..])
    );
    assert_eq!(
        p.text(IdentifierField::Application).file_identifier(),
        Some(&b"APP.TXT;1"[..])
    );
    // Not for the other fields, and not when the low line is not first.
    let img = field(41, 32, b"_NOTAFILE");
    let iso = Iso::open(&img[..]).unwrap();
    assert_eq!(
        iso.primary()
            .text(IdentifierField::Volume)
            .file_identifier(),
        None
    );
    assert_eq!(
        TextField::new(b"_X", CharacterSet::A).file_identifier(),
        None
    );
    let img = field(319, 128, b"A_B");
    let iso = Iso::open(&img[..]).unwrap();
    assert_eq!(
        iso.primary()
            .text(IdentifierField::Publisher)
            .file_identifier(),
        None
    );
}

/// The real images of `D:\reference\isokit-isos`, read only: `ISOKIT_REAL_ISO=<path to one .iso>`.
/// The expected values were read from each image's raw descriptor and compared with `tar.exe -tvf`, which
/// prints the root record's date and time in local time (UTC-7 or UTC-8 on the machine that ran it).
#[test]
#[ignore = "needs ISOKIT_REAL_ISO"]
fn vd_datetime_and_text_fields_on_a_real_image() {
    let Ok(path) = std::env::var("ISOKIT_REAL_ISO") else {
        return;
    };
    let img = std::fs::read(&path).unwrap();
    let iso = Iso::open(&img[..]).unwrap();
    let p = iso.primary();
    let name = path.rsplit(['/', '\\']).next().unwrap();
    if name.starts_with("alpine") {
        assert_eq!(
            p.creation_time().unwrap().unwrap(),
            dt(2026, 12, 3, 21, 8, 30, 0, 0)
        );
        assert_eq!(p.modification_time().unwrap(), p.creation_time().unwrap());
        assert_eq!(p.expiration_time(), Ok(None));
        assert_eq!(p.effective_time(), Ok(None));
        // tar prints Dec 03 13:13 for the root: 21:13:33 UTC, 8 hours west.
        assert_eq!(
            iso.root().recording_time().unwrap().unwrap(),
            dt(2026, 12, 3, 21, 13, 33, 0, 0)
        );
        assert_eq!(p.text(IdentifierField::System).trimmed(), b"LINUX");
        assert_eq!(
            p.text(IdentifierField::Volume).trimmed(),
            b"alpine-virt 3.25.0 x86_64"
        );
        assert!(p.text(IdentifierField::Publisher).is_unspecified());
        assert!(p.text(IdentifierField::Copyright).is_unspecified());
        assert!(
            p.text(IdentifierField::DataPreparer)
                .trimmed()
                .starts_with(b"XORRISO-1.5.8")
        );
    } else if name.starts_with("Core") {
        assert_eq!(
            p.creation_time().unwrap().unwrap(),
            dt(2026, 7, 16, 14, 3, 50, 26, 8)
        );
        assert_eq!(p.creation_time().unwrap().unwrap().offset_minutes(), 120);
        assert_eq!(p.effective_time().unwrap(), p.creation_time().unwrap());
        assert_eq!(p.expiration_time(), Ok(None));
        // tar prints Oct 28 2015 for the root.
        assert_eq!(
            iso.root().recording_time().unwrap().unwrap(),
            dt(2015, 10, 28, 8, 39, 26, 0, 4)
        );
        assert_eq!(p.text(IdentifierField::Volume).trimmed(), b"Core");
        assert!(
            p.text(IdentifierField::Application)
                .trimmed()
                .starts_with(b"MKISOFS ISO9660/HFS/UDF")
        );
    } else if name.starts_with("debian") {
        assert_eq!(
            p.creation_time().unwrap().unwrap(),
            dt(2026, 11, 16, 9, 27, 16, 0, 0)
        );
        assert_eq!(p.expiration_time(), Ok(None));
        // tar prints Nov 16 10:21 for the root: 18:21:28 UTC, 8 hours west.
        assert_eq!(
            iso.root().recording_time().unwrap().unwrap(),
            dt(2026, 11, 16, 18, 21, 28, 0, 0)
        );
        assert_eq!(p.text(IdentifierField::Volume).trimmed(), b"ISOIMAGE");
        assert!(p.text(IdentifierField::System).is_unspecified());
    } else {
        panic!("no expectations for {name}");
    }
}

/// A boot record descriptor (ECMA-119 9.2, Table 2): every byte from BP 8 on is its own value, so a field
/// read from the wrong offset or of the wrong length shows.
fn boot_descriptor(version: u8, fill: u8) -> Vec<u8> {
    let mut d: Vec<u8> = (0..SECTOR).map(|i| (i as u8) ^ fill).collect();
    d[0] = 0;
    d[1..6].copy_from_slice(b"CD001");
    d[6] = version;
    d
}

#[test]
fn vd_boot_record() {
    // Boot records in the set before the primary descriptor and after it; sectors 16 and 18.
    let (first, second) = (boot_descriptor(1, 0x00), boot_descriptor(2, 0x5A));
    let mut img = volume();
    img.splice(16 * SECTOR..16 * SECTOR, first.clone());
    img.splice(18 * SECTOR..18 * SECTOR, second.clone());
    let iso = Iso::open(&img[..]).unwrap();
    let got = iso.boot_records().unwrap();
    assert_eq!(got.len(), 2);
    for (record, (sector, raw, version)) in got.iter().zip([(16, &first, 1), (18, &second, 2)]) {
        assert_eq!(record.sector, sector);
        assert_eq!(record.version, version);
        // BP 8 to 39, BP 40 to 71, BP 72 to 2 048.
        assert_eq!(record.boot_system_id[..], raw[7..39]);
        assert_eq!(record.boot_id[..], raw[39..71]);
        assert_eq!(record.system_use.len(), 1977);
        assert_eq!(record.system_use[..], raw[71..]);
    }
    // El Torito data is not parsed here: it is only bytes of the system use field.
    let mut boot = boot_descriptor(1, 0);
    boot[7..39].fill(b' ');
    boot[7..30].copy_from_slice(b"EL TORITO SPECIFICATION");
    boot[71..75].copy_from_slice(&21u32.to_le_bytes());
    let mut img = volume();
    img.splice(17 * SECTOR..17 * SECTOR, boot);
    let got = Iso::open(&img[..]).unwrap().boot_records().unwrap();
    assert_eq!(&got[0].boot_system_id[..23], b"EL TORITO SPECIFICATION");
    assert_eq!(got[0].system_use[..4], 21u32.to_le_bytes());
    // No boot record, no entry.
    assert_eq!(
        Iso::open(&volume()[..]).unwrap().boot_records().unwrap(),
        []
    );
}

#[test]
fn pt_read() {
    // The whole row end to end; the cases are in `tests/path_table.rs`.
    let v = common::tree_volume(&common::TREE, &[0, 1, 2, 3, 4], false);
    let iso = Iso::open(&v.img[..]).unwrap();
    let l = iso.path_table(PathTableOccurrence::L).unwrap().unwrap();
    let m = iso.path_table(PathTableOccurrence::M).unwrap().unwrap();
    assert_eq!(l, m);
    assert_eq!(l.len(), 5);
    assert_eq!(
        (l[3].identifier.as_slice(), l[3].extent, l[3].parent),
        (&b"CCC"[..], 21, 2)
    );
    assert_eq!(iso.check_path_tables().unwrap(), []);
}

#[test]
fn sysarea_read() {
    // Sixteen sectors, each a different byte, with the two bytes a master boot record ends in at 510.
    let mut img = volume();
    for (i, b) in img[..16 * SECTOR].iter_mut().enumerate() {
        *b = (i / SECTOR) as u8 + 1;
    }
    img[510] = 0x55;
    img[511] = 0xAA;
    let iso = Iso::open(&img[..]).unwrap();
    let area = iso.system_area().unwrap();
    // Exactly logical sectors 0 to 15: not sector 16, the first descriptor.
    assert_eq!(area.len(), 16 * SECTOR);
    assert_eq!(SYSTEM_AREA_BYTES, 16 * SECTOR);
    assert_eq!(SYSTEM_AREA_SECTORS, 16);
    assert_eq!(area[..], img[..16 * SECTOR]);
    assert_eq!(area[15 * SECTOR], 16);
    assert_eq!(area[16 * SECTOR - 1], 16);
    // Bytes, not a partition table: nothing in them is read.
    assert_eq!(area[510..512], [0x55, 0xAA]);
}

/// A source that holds the image except that reads of the system area fail.
struct Broken(Vec<u8>);

impl ByteSource for Broken {
    fn len(&self) -> u64 {
        self.0.len() as u64
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), Error> {
        if offset < 16 * SECTOR as u64 {
            return Err(Error::Source);
        }
        self.0[..].read_at(offset, buf)
    }
}

#[test]
fn sysarea_read_failures_are_errors() {
    let iso = Iso::open(Broken(volume())).unwrap();
    assert_eq!(iso.system_area(), Err(Error::Source));
}

#[test]
#[ignore = "dir.ear: not built (M4)"]
fn dir_ear() {}

#[test]
#[ignore = "dir.xa: not built (M4)"]
fn dir_xa() {}

#[test]
#[ignore = "file.interleaved: not built (M4)"]
fn file_interleaved() {}

#[test]
#[ignore = "udf.bridge: not built (M4)"]
fn udf_bridge() {}
