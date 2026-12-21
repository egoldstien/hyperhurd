//! The `vd.*` rows of `ROADMAP.md`.
#![allow(clippy::cast_possible_truncation)]

mod common;

use common::{SECTOR, b16, volume};
use isokit::{DescriptorKind, Error, Iso};

#[test]
fn vd_scan_finds_descriptors() {
    let img = volume();
    let iso = Iso::open(&img[..]).unwrap();
    let kinds: Vec<_> = iso
        .descriptors()
        .iter()
        .map(|d| (d.sector, d.kind))
        .collect();
    assert_eq!(
        kinds,
        [
            (16, DescriptorKind::Primary),
            (17, DescriptorKind::Terminator)
        ]
    );
}

#[test]
fn vd_scan_lists_boot_and_supplementary_descriptors() {
    // A boot record (type 0) and a supplementary descriptor (type 2) between the primary and the
    // terminator are listed, not interpreted.
    let mut img = volume();
    let term = img[17 * SECTOR..18 * SECTOR].to_vec();
    let mut boot = vec![0u8; SECTOR];
    boot[1..6].copy_from_slice(b"CD001");
    boot[6] = 1;
    let mut svd = boot.clone();
    svd[0] = 2;
    let mut tail = boot;
    tail.extend(svd);
    tail.extend(term);
    img.splice(17 * SECTOR..18 * SECTOR, tail);
    // The directories moved down two sectors; only the descriptor set is under test, so open it.
    let iso = Iso::open(&img[..]).unwrap();
    let kinds: Vec<_> = iso.descriptors().iter().map(|d| d.kind).collect();
    assert_eq!(
        kinds,
        [
            DescriptorKind::Primary,
            DescriptorKind::Boot,
            DescriptorKind::Supplementary,
            DescriptorKind::Terminator
        ]
    );
}

#[test]
fn vd_not_iso_is_an_error() {
    assert_eq!(
        Iso::open(&vec![0u8; 20 * SECTOR][..]).unwrap_err(),
        Error::NotIso9660 { sector: 16 }
    );
    assert_eq!(Iso::open(&[][..]).unwrap_err(), Error::Truncated);
}

#[test]
fn vd_no_terminator_and_no_primary() {
    let mut img = volume();
    img[17 * SECTOR] = 0; // the terminator becomes a boot record; sector 18 is then not CD001
    assert_eq!(
        Iso::open(&img[..]).unwrap_err(),
        Error::NotIso9660 { sector: 18 }
    );
    let mut img = volume();
    img[16 * SECTOR] = 0; // the primary becomes a boot record
    assert_eq!(Iso::open(&img[..]).unwrap_err(), Error::NoPrimary);
}

#[test]
fn vd_pvd_fields() {
    let img = volume();
    let iso = Iso::open(&img[..]).unwrap();
    let p = iso.primary();
    assert_eq!(&p.system_id[..5], b"LINUX");
    assert_eq!(&p.volume_id[..8], b"ISOKIT_T");
    assert_eq!(p.volume_space_size, 24);
    assert_eq!(p.volume_set_size, 1);
    assert_eq!(p.volume_sequence_number, 1);
    assert_eq!(p.logical_block_size, 2048);
    assert_eq!(p.path_table_size, 10);
    assert_eq!(p.path_table_l, 21);
    assert_eq!(p.path_table_m, 22);
    assert_eq!(p.file_structure_version, 1);
    assert_eq!(iso.root().extent, 18);
    assert!(iso.root().is_directory());
}

#[test]
fn vd_both_byte_order_halves_must_agree() {
    for (at, what) in [
        (80 + 4, "volume space size"),
        (120, "volume set size"),
        (128 + 2, "logical block size"),
        (132, "path table size"),
    ] {
        let mut img = volume();
        img[16 * SECTOR + at] ^= 0x01;
        assert_eq!(
            Iso::open(&img[..]).unwrap_err(),
            Error::BothByteOrder(what),
            "{what}"
        );
    }
}

#[test]
fn vd_block_size_is_checked() {
    for bad in [0u16, 256, 3000, 4096] {
        let mut img = volume();
        img[16 * SECTOR + 128..16 * SECTOR + 132].copy_from_slice(&b16(bad));
        assert_eq!(
            Iso::open(&img[..]).unwrap_err(),
            Error::BadBlockSize(u32::from(bad))
        );
    }
    for good in [512u16, 1024, 2048] {
        let mut img = volume();
        img[16 * SECTOR + 128..16 * SECTOR + 132].copy_from_slice(&b16(good));
        Iso::open(&img[..]).unwrap();
    }
}

#[test]
fn vd_version_and_structure_version_are_checked() {
    let mut img = volume();
    img[16 * SECTOR + 6] = 2;
    assert!(matches!(
        Iso::open(&img[..]).unwrap_err(),
        Error::BadDescriptor(_)
    ));
    let mut img = volume();
    img[16 * SECTOR + 881] = 2;
    assert!(matches!(
        Iso::open(&img[..]).unwrap_err(),
        Error::BadDescriptor(_)
    ));
}

#[test]
fn vd_root_record_must_be_a_34_byte_directory() {
    let mut img = volume();
    img[16 * SECTOR + 156 + 25] = 0; // not a directory
    assert!(matches!(
        Iso::open(&img[..]).unwrap_err(),
        Error::BadDescriptor(_)
    ));
}

#[test]
fn vd_set_without_a_terminator_is_an_error() {
    // The primary, then 64 boot records: the descriptor cap is reached with no terminator.
    let mut img = vec![0u8; 16 * SECTOR];
    let full = volume();
    img.extend_from_slice(&full[16 * SECTOR..17 * SECTOR]);
    for _ in 0..70 {
        let mut boot = vec![0u8; SECTOR];
        boot[1..6].copy_from_slice(b"CD001");
        boot[6] = 1;
        img.extend(boot);
    }
    assert_eq!(Iso::open(&img[..]).unwrap_err(), Error::NoTerminator);
}
