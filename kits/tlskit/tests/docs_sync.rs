//! The documentation lists stay in step with the code and the notes directory (std only).
//!
//! * every `docs/notes/*.md` file is named in `docs/layout.md`, and the "Notes files" list names no file that is gone;
//! * every `pub mod` of `src/lib.rs` appears as a backticked name in the module table of the crate documentation
//!   (`src/lib.rs`), in the module table of `docs/layout.md` and in that of `README.md`.

#![allow(clippy::case_sensitive_file_extension_comparisons)] // the files are ours and named in lower case

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read(rel: &str) -> String {
    fs::read_to_string(root().join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"))
}

/// The public module names of `src/lib.rs`: each `pub mod name;`, and each module of `cryptokit` it re-exports in
/// its `pub use cryptokit::{...};` list.
fn pub_mods() -> BTreeSet<String> {
    let lib = read("src/lib.rs");
    let declared = lib
        .lines()
        .filter_map(|l| l.strip_prefix("pub mod "))
        .filter_map(|l| l.strip_suffix(';'));
    let reexported = lib
        .split_once("pub use cryptokit::{")
        .and_then(|(_, rest)| rest.split_once("};"))
        .map_or("", |(list, _)| list)
        .split(',')
        .map(str::trim)
        .filter(|n| !n.is_empty());
    declared.chain(reexported).map(str::to_owned).collect()
}

/// The text of the module tables: Markdown table rows (`| ... |`), with a leading `//!` removed.
fn table_rows(text: &str) -> String {
    text.lines()
        .map(|l| l.trim_start().trim_start_matches("//!").trim_start())
        .filter(|l| l.starts_with('|'))
        .collect::<Vec<_>>()
        .join("\n")
}

fn missing_modules(table: &str) -> Vec<String> {
    pub_mods()
        .into_iter()
        .filter(|m| !table.contains(&format!("`{m}`")))
        .collect()
}

/// The `.md` file names in `docs/notes`.
fn notes_files() -> Vec<String> {
    let mut v: Vec<String> = fs::read_dir(root().join("docs/notes"))
        .expect("docs/notes")
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".md"))
        .collect();
    v.sort();
    v
}

fn unmentioned_notes(layout: &str) -> Vec<String> {
    notes_files()
        .into_iter()
        .filter(|n| !layout.contains(&format!("`{n}`")))
        .collect()
}

#[test]
fn the_scan_finds_the_modules_and_the_notes() {
    // Guards against a scan that silently sees nothing and so "passes".
    let mods = pub_mods();
    for m in ["tls", "tls12", "tls13", "record", "wire", "sha2"] {
        assert!(mods.contains(m), "{m} not found in src/lib.rs");
    }
    assert!(notes_files().iter().any(|n| n == "tls13.md"));
    assert!(table_rows(&read("src/lib.rs")).contains("`wire`"));
}

#[test]
fn every_pub_mod_is_in_the_crate_documentation_table() {
    let missing = missing_modules(&table_rows(&read("src/lib.rs")));
    assert!(
        missing.is_empty(),
        "not in the table in src/lib.rs: {missing:?}"
    );
}

#[test]
fn every_pub_mod_is_in_the_layout_table() {
    let missing = missing_modules(&table_rows(&read("docs/layout.md")));
    assert!(
        missing.is_empty(),
        "not in the table in docs/layout.md: {missing:?}"
    );
}

#[test]
fn every_pub_mod_is_in_the_readme() {
    let missing = missing_modules(&table_rows(&read("README.md")));
    assert!(
        missing.is_empty(),
        "not in the table in README.md: {missing:?}"
    );
}

#[test]
fn every_notes_file_is_listed_in_the_layout_notes() {
    let missing = unmentioned_notes(&read("docs/layout.md"));
    assert!(
        missing.is_empty(),
        "docs/notes files not listed in docs/layout.md (one line each, name in backticks): {missing:?}"
    );
}

#[test]
fn the_layout_lists_no_notes_file_that_does_not_exist() {
    let layout = read("docs/layout.md");
    let (_, layout) = layout
        .split_once("## Notes files")
        .expect("the Notes files section");
    let have: BTreeSet<String> = notes_files().into_iter().collect();
    let listed: Vec<&str> = layout
        .lines()
        .filter_map(|l| l.strip_prefix("- `"))
        .filter_map(|l| l.split('`').next())
        .filter(|n| n.ends_with(".md"))
        .collect();
    assert!(listed.len() > 3, "the Notes files list has entries");
    let stale: Vec<&&str> = listed.iter().filter(|n| !have.contains(**n)).collect();
    assert!(
        stale.is_empty(),
        "listed in docs/layout.md but absent from docs/notes: {stale:?}"
    );
}
