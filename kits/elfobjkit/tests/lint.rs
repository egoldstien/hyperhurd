//! `hostile.noio`: the core has no file, network, clock or randomness access, and no unsafe code.

use std::fs;
use std::path::Path;

/// Source tokens the sans-I/O core must never contain (outside `tests/`).
const FORBIDDEN: &[&str] = &[
    "std::fs",
    "std::net",
    "std::io",
    "std::env",
    "std::process",
    "std::time",
    "SystemTime",
    "Instant::",
    "rand::",
    "getrandom",
    "unsafe",
];

fn rust_files(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    for e in fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            rust_files(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

#[test]
fn core_has_no_io_and_no_unsafe() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    rust_files(&root.join("src"), &mut files);
    assert!(files.len() >= 4, "found only {files:?}");
    for f in files {
        let text = fs::read_to_string(&f).unwrap();
        for tok in FORBIDDEN {
            assert!(!text.contains(tok), "{} contains `{tok}`", f.display());
        }
    }
    // The manifest forbids unsafe for the whole crate and has no dependencies.
    let manifest = fs::read_to_string(root.join("Cargo.toml")).unwrap();
    assert!(manifest.contains("unsafe_code = \"forbid\""));
    assert!(
        !manifest.contains("[dependencies]"),
        "the crate has no dependencies"
    );
}
