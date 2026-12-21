//! The `path.*` rows of `ROADMAP.md`.
#![allow(clippy::cast_possible_truncation)]

mod common;

use common::{KERNEL_LEN, volume};
use isokit::{Error, Iso};

#[test]
fn path_lookup_finds_files_and_directories() {
    let img = volume();
    let iso = Iso::open(&img[..]).unwrap();
    assert_eq!(iso.lookup("/").unwrap(), *iso.root());
    assert_eq!(iso.lookup("").unwrap(), *iso.root());
    let boot = iso.lookup("/BOOT").unwrap();
    assert!(boot.is_directory());
    assert_eq!(boot.extent, 19);
    let readme = iso.lookup("README.TXT").unwrap();
    assert_eq!((readme.extent, readme.data_len), (20, 6));
    let kernel = iso.lookup("BOOT/VMLINUZ").unwrap();
    assert_eq!((kernel.extent, kernel.data_len), (21, KERNEL_LEN as u32));
}

#[test]
fn path_names_match_ignoring_case_version_and_an_empty_extension() {
    let img = volume();
    let iso = Iso::open(&img[..]).unwrap();
    for p in [
        "readme.txt",
        "README.TXT;1",
        "Readme.Txt",
        "//README.TXT",
        "boot/vmlinuz",
        "boot/vmlinuz.",
        "BOOT/VMLINUZ.;1",
    ] {
        iso.lookup(p).unwrap_or_else(|e| panic!("{p}: {e}"));
    }
}

#[test]
fn path_misses_are_errors_not_empty_results() {
    let img = volume();
    let iso = Iso::open(&img[..]).unwrap();
    assert_eq!(iso.lookup("NOPE").unwrap_err(), Error::NotFound);
    assert_eq!(iso.lookup("BOOT/NOPE").unwrap_err(), Error::NotFound);
    assert_eq!(iso.lookup("README").unwrap_err(), Error::NotFound);
    assert_eq!(iso.lookup("README.TXT;2").unwrap_err(), Error::NotFound);
    assert_eq!(
        iso.lookup("README.TXT/X").unwrap_err(),
        Error::NotADirectory
    );
}

#[test]
fn path_dots_are_refused_and_the_dot_entries_are_not_names() {
    let img = volume();
    let iso = Iso::open(&img[..]).unwrap();
    assert_eq!(iso.lookup("BOOT/..").unwrap_err(), Error::InvalidPath);
    assert_eq!(iso.lookup("./BOOT").unwrap_err(), Error::InvalidPath);
    // The 0x00 and 0x01 identifiers never match a typed name.
    assert_eq!(iso.lookup("\u{0}").unwrap_err(), Error::NotFound);
    assert_eq!(iso.lookup("\u{1}").unwrap_err(), Error::NotFound);
}

#[test]
fn path_a_directory_is_not_matched_with_a_version_suffix() {
    let img = volume();
    let iso = Iso::open(&img[..]).unwrap();
    assert_eq!(iso.lookup("BOOT;1").unwrap_err(), Error::NotFound);
}
