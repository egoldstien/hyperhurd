//! The crate's own rules, checked against its files.

const MANIFEST: &str = include_str!("../Cargo.toml");
const LIBRARY: &str = include_str!("../src/lib.rs");

#[test]
fn public_api_names_the_crate() {
    assert_eq!(cryptokit::name(), "cryptokit");
}

#[test]
fn manifest_declares_no_dependency() {
    for line in MANIFEST.lines().map(str::trim) {
        assert!(
            !(line.starts_with('[') && line.contains("dependencies")),
            "a dependency table: {line}"
        );
    }
}

#[test]
fn manifest_forbids_unsafe() {
    assert!(
        MANIFEST
            .lines()
            .any(|l| l.trim() == r#"unsafe_code = "forbid""#)
    );
}

#[test]
fn library_is_no_std() {
    assert!(LIBRARY.lines().any(|l| l.trim() == "#![no_std]"));
}
