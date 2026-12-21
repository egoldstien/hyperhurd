//! The `file.*` rows of `ROADMAP.md`.
#![allow(clippy::cast_possible_truncation)]

mod common;

use common::{KERNEL_LEN, README, SECTOR, pattern, rec_with, volume};
use isokit::{Error, Iso};

#[test]
fn file_read_returns_the_bytes() {
    let img = volume();
    let iso = Iso::open(&img[..]).unwrap();
    let r = iso.lookup("README.TXT").unwrap();
    assert_eq!(iso.read_file(&r, 1 << 20).unwrap(), README);
    let k = iso.lookup("BOOT/VMLINUZ").unwrap();
    assert_eq!(iso.read_file(&k, 1 << 20).unwrap(), pattern(KERNEL_LEN));
}

#[test]
fn file_read_at_is_bounded_by_the_file_not_the_sector() {
    let img = volume();
    let iso = Iso::open(&img[..]).unwrap();
    let k = iso.lookup("BOOT/VMLINUZ").unwrap();
    let want = pattern(KERNEL_LEN);
    let mut buf = [0u8; 100];
    // Across a sector boundary.
    assert_eq!(iso.read_file_at(&k, 2000, &mut buf).unwrap(), 100);
    assert_eq!(&buf[..], &want[2000..2100]);
    // A short read at the end of the file: the zero padding of the last sector is not file data.
    assert_eq!(
        iso.read_file_at(&k, KERNEL_LEN as u64 - 10, &mut buf)
            .unwrap(),
        10
    );
    assert_eq!(&buf[..10], &want[KERNEL_LEN - 10..]);
    // At and past the end.
    assert_eq!(
        iso.read_file_at(&k, KERNEL_LEN as u64, &mut buf).unwrap(),
        0
    );
    assert_eq!(iso.read_file_at(&k, u64::MAX, &mut buf).unwrap(), 0);
    assert_eq!(iso.read_file_at(&k, 0, &mut []).unwrap(), 0);
}

#[test]
fn file_read_over_the_cap_is_refused() {
    let img = volume();
    let iso = Iso::open(&img[..]).unwrap();
    let k = iso.lookup("BOOT/VMLINUZ").unwrap();
    assert_eq!(
        iso.read_file(&k, KERNEL_LEN as u64 - 1).unwrap_err(),
        Error::TooLarge
    );
    assert_eq!(
        iso.read_file(&k, KERNEL_LEN as u64).unwrap().len(),
        KERNEL_LEN
    );
}

#[test]
fn file_extent_outside_the_volume_or_the_source_is_an_error() {
    let img = volume();
    let iso = Iso::open(&img[..]).unwrap();
    let mut k = iso.lookup("BOOT/VMLINUZ").unwrap();
    k.extent = 22; // 22 * 2048 + 5000 > 24 * 2048
    assert_eq!(iso.read_file(&k, 1 << 20).unwrap_err(), Error::OutOfVolume);
    let mut buf = [0u8; 4];
    assert_eq!(
        iso.read_file_at(&k, 0, &mut buf).unwrap_err(),
        Error::OutOfVolume
    );
    // A 4 GiB claim inside a volume that says it is that big, on a source that is not.
    let mut big = volume();
    big[16 * SECTOR + 80..16 * SECTOR + 88].copy_from_slice(&common::b32(u32::MAX));
    let iso = Iso::open(&big[..]).unwrap();
    let mut huge = iso.lookup("BOOT/VMLINUZ").unwrap();
    huge.data_len = u32::MAX - 100_000;
    assert_eq!(
        iso.read_file(&huge, u64::MAX).unwrap_err(),
        Error::Truncated
    );
}

#[test]
fn file_a_truncated_source_is_an_error() {
    let img = volume();
    let short = &img[..23 * SECTOR + 100];
    let iso = Iso::open(short).unwrap();
    let k = iso.lookup("BOOT/VMLINUZ").unwrap();
    assert_eq!(iso.read_file(&k, 1 << 20).unwrap_err(), Error::Truncated);
}

#[test]
fn file_directories_and_unbuilt_modes_are_named_errors() {
    let img = volume();
    let iso = Iso::open(&img[..]).unwrap();
    let boot = iso.lookup("BOOT").unwrap();
    assert_eq!(
        iso.read_file(&boot, 1 << 20).unwrap_err(),
        Error::IsADirectory
    );
    let mut f = iso.lookup("README.TXT").unwrap();
    f.flags.0 |= 0x80;
    assert!(matches!(
        iso.read_file(&f, 1 << 20).unwrap_err(),
        Error::BadRecord(_)
    ));
    let mut f = iso.lookup("README.TXT").unwrap();
    f.file_unit_size = 1;
    assert_eq!(iso.read_file(&f, 1 << 20).unwrap_err(), Error::Interleaved);
}

#[test]
fn file_data_starts_after_the_extended_attribute_record() {
    // 7.4.4.3: with an extended attribute record of one block, the file starts one block into the
    // extent. Block 19 stands in for the record; block 20 holds the data.
    let mut img = volume();
    let extent = common::dir_extent(&[
        common::rec(18, 2048, 2, &[0]),
        common::rec(18, 2048, 2, &[1]),
        rec_with(19, 6, 0, b"EAR.TXT;1", 1, &[]),
    ]);
    img[18 * SECTOR..19 * SECTOR].copy_from_slice(&extent);
    let iso = Iso::open(&img[..]).unwrap();
    let f = iso.lookup("EAR.TXT").unwrap();
    assert_eq!(iso.read_file(&f, 1 << 20).unwrap(), README);
}
