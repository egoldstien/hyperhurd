//! The `dir.*` rows of `ROADMAP.md`.
#![allow(clippy::cast_possible_truncation)]

mod common;

use common::{SECTOR, dir_extent, rec, rec_with, volume};
use isokit::{Error, Iso};

#[test]
fn dir_record_fields() {
    let img = volume();
    let iso = Iso::open(&img[..]).unwrap();
    let list = iso.read_dir(iso.root()).unwrap();
    let readme = &list[3];
    assert_eq!(readme.identifier, b"README.TXT;1");
    assert_eq!((readme.extent, readme.data_len), (20, 6));
    assert_eq!(readme.recorded, [126, 12, 5, 1, 2, 3, 0]);
    assert_eq!(readme.volume_sequence_number, 1);
    assert!(!readme.is_directory());
    assert!(!readme.is_interleaved());
    // 33 + 12 = 45 is odd, so there is no padding byte and the record is 45 + 1 (even) bytes.
    assert_eq!(readme.len, 46);
}

#[test]
fn dir_walk_lists_dots_and_entries_in_order() {
    let img = volume();
    let iso = Iso::open(&img[..]).unwrap();
    let list = iso.read_dir(iso.root()).unwrap();
    assert_eq!(list.len(), 4);
    assert!(list[0].is_self());
    assert!(list[1].is_parent());
    assert_eq!(list[2].identifier, b"BOOT");
    assert!(list[2].is_directory());
}

#[test]
fn dir_walk_skips_zero_padding_between_sectors() {
    // Two sectors: the first nearly full, the second record starts at the sector boundary (7.8.1.2).
    let mut records = vec![rec(18, 4096, 2, &[0]), rec(18, 4096, 2, &[1])];
    for i in 0..80 {
        records.push(rec(30, 1, 0, format!("FILE{i:03}.TXT;1").as_bytes()));
    }
    let extent = dir_extent(&records);
    assert!(extent.len() >= 2 * SECTOR);
    let mut img = volume();
    let root_at = 18 * SECTOR;
    // Make the root directory two sectors by appending a sector and growing its length in the PVD
    // and in the root's own records is not needed: build a fresh volume around this extent.
    img.truncate(root_at);
    img.extend_from_slice(&extent);
    img.resize(30 * SECTOR, 0);
    let root = rec(18, extent.len() as u32, 2, &[0]);
    let pvd = common::pvd(30, &root);
    img[16 * SECTOR..17 * SECTOR].copy_from_slice(&pvd);
    let iso = Iso::open(&img[..]).unwrap();
    let list = iso.read_dir(iso.root()).unwrap();
    assert_eq!(list.len(), 82);
    assert_eq!(list[81].identifier, b"FILE079.TXT;1");
}

#[test]
fn dir_system_use_and_padding_are_split_from_the_identifier() {
    let mut img = volume();
    let with_su = rec_with(20, 6, 0, b"A.;1", 0, b"RRXX");
    let extent = dir_extent(&[rec(18, 2048, 2, &[0]), rec(18, 2048, 2, &[1]), with_su]);
    img[18 * SECTOR..19 * SECTOR].copy_from_slice(&extent);
    let iso = Iso::open(&img[..]).unwrap();
    let list = iso.read_dir(iso.root()).unwrap();
    assert_eq!(list[2].identifier, b"A.;1");
    // LEN_FI = 4 is even, so one padding byte sits between the identifier and the system use field.
    assert_eq!(list[2].system_use, b"RRXX");
}

fn root_with(record: &[u8]) -> Vec<u8> {
    let mut img = volume();
    let mut sector = vec![0u8; SECTOR];
    let (a, b) = (rec(18, 2048, 2, &[0]), rec(18, 2048, 2, &[1]));
    sector[..34].copy_from_slice(&a);
    sector[34..68].copy_from_slice(&b);
    sector[68..68 + record.len()].copy_from_slice(record);
    img[18 * SECTOR..19 * SECTOR].copy_from_slice(&sector);
    img
}

#[test]
fn dir_malformed_records_are_errors() {
    let good = rec(20, 6, 0, b"X.;1");
    // Shorter than 34 bytes.
    let mut r = good.clone();
    r[0] = 20;
    let img = root_with(&r);
    let iso = Iso::open(&img[..]).unwrap();
    assert!(matches!(iso.read_dir(iso.root()), Err(Error::BadRecord(_))));
    // LEN_FI runs past the record.
    let mut r = good.clone();
    r[32] = 200;
    let img = root_with(&r);
    let iso = Iso::open(&img[..]).unwrap();
    assert!(matches!(iso.read_dir(iso.root()), Err(Error::BadRecord(_))));
    // LEN_FI of zero.
    let mut r = good.clone();
    r[32] = 0;
    let img = root_with(&r);
    let iso = Iso::open(&img[..]).unwrap();
    assert!(matches!(iso.read_dir(iso.root()), Err(Error::BadRecord(_))));
    // A record that runs past the end of its logical sector (here the directory is 80 bytes long).
    let mut short = root_with(&rec(20, 6, 0, b"LONGNAME.TXT;1"));
    short[16 * SECTOR + 156 + 10..16 * SECTOR + 156 + 18].copy_from_slice(&common::b32(80));
    let iso = Iso::open(&short[..]).unwrap();
    assert!(matches!(iso.read_dir(iso.root()), Err(Error::BadRecord(_))));
    // Extent halves disagree.
    let mut r = good;
    r[2 + 4] ^= 1;
    let img = root_with(&r);
    let iso = Iso::open(&img[..]).unwrap();
    assert_eq!(
        iso.read_dir(iso.root()).unwrap_err(),
        Error::BothByteOrder("extent location")
    );
}

#[test]
fn dir_read_of_a_file_or_an_oversized_or_escaping_directory_is_an_error() {
    let img = volume();
    let iso = Iso::open(&img[..]).unwrap();
    let list = iso.read_dir(iso.root()).unwrap();
    assert_eq!(iso.read_dir(&list[3]).unwrap_err(), Error::NotADirectory);
    // A directory claiming 4 GiB is refused before anything is allocated.
    let mut huge = list[2].clone();
    huge.data_len = u32::MAX;
    assert_eq!(iso.read_dir(&huge).unwrap_err(), Error::TooLarge);
    // A directory whose extent leaves the volume space.
    let mut out = list[2].clone();
    out.extent = 24;
    assert_eq!(iso.read_dir(&out).unwrap_err(), Error::OutOfVolume);
}

#[test]
fn dir_bytes_after_the_first_zero_length_are_unused() {
    // 7.8.1.2: unused byte positions after the last record of a sector are (00), so a record-shaped
    // run after zeros is not a record and is not listed.
    let mut img = volume();
    let stray = rec(20, 6, 0, b"STRAY.TXT;1");
    img[18 * SECTOR + 1000..18 * SECTOR + 1000 + stray.len()].copy_from_slice(&stray);
    let iso = Iso::open(&img[..]).unwrap();
    let list = iso.read_dir(iso.root()).unwrap();
    assert_eq!(list.len(), 4);
    assert!(list.iter().all(|r| r.identifier != b"STRAY.TXT;1"));
}

#[test]
fn dir_record_shorter_than_the_fixed_part_is_an_error_not_a_panic() {
    // A 10-byte directory whose first length byte says 5: the fixed part (34 bytes) does not fit.
    let mut img = volume();
    img[16 * SECTOR + 156 + 10..16 * SECTOR + 156 + 18].copy_from_slice(&common::b32(10));
    img[18 * SECTOR] = 5;
    let iso = Iso::open(&img[..]).unwrap();
    assert!(matches!(iso.read_dir(iso.root()), Err(Error::BadRecord(_))));
}
