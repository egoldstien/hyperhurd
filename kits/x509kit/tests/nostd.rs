//! Build constraints that CI also checks, repeated as tests so a plain `cargo test` catches them: the library is
//! `no_std`, nothing in `src` names `std`, the dependency tables hold only the sibling first-party crates, and the
//! MSRV is declared the same way everywhere.
#![allow(
    clippy::cast_possible_truncation,
    clippy::doc_markdown,
    clippy::explicit_iter_loop,
    clippy::items_after_statements,
    clippy::needless_pass_by_value,
    clippy::redundant_clone,
    clippy::too_many_lines,
    clippy::cast_sign_loss,
    clippy::similar_names,
    clippy::many_single_char_names
)]

use std::path::{Path, PathBuf};

fn root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

fn read(rel: &str) -> String {
    std::fs::read_to_string(root().join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"))
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("src directory").flatten() {
        let p = entry.path();
        if p.is_dir() {
            rust_files(&p, out);
        } else if p.extension().is_some_and(|e| e == "rs") {
            out.push(p);
        }
    }
}

/// Lines that name `std::` as a path, `extern crate std` or `use std`, ignoring comment lines.
fn std_paths(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for (n, line) in text.lines().enumerate() {
        if line.trim_start().starts_with("//") {
            continue;
        }
        let b = line.as_bytes();
        let mut from = 0;
        while let Some(i) = line[from..].find("std::") {
            let at = from + i;
            let before = at.checked_sub(1).map(|j| b[j]);
            if !before.is_some_and(|c| c.is_ascii_alphanumeric() || c == b'_') {
                out.push(format!("line {}: {}", n + 1, line.trim()));
            }
            from = at + 5;
        }
        if line.contains("extern crate std") || line.trim_start().starts_with("use std") {
            out.push(format!("line {}: {}", n + 1, line.trim()));
        }
    }
    out
}

#[test]
fn library_source_names_no_std_path() {
    let lib = read("src/lib.rs");
    assert!(
        lib.lines().any(|l| l.trim() == "#![no_std]"),
        "src/lib.rs must be #![no_std]"
    );
    let mut files = Vec::new();
    rust_files(&root().join("src"), &mut files);
    assert_ne!(files, Vec::<PathBuf>::new());
    for f in files {
        let text = std::fs::read_to_string(&f).expect("read src file");
        // Unit-test modules may use std; they are cfg(test) and not part of the library build.
        let lib_part = text.split("#[cfg(test)]").next().unwrap_or("");
        let hits = std_paths(lib_part);
        assert!(hits.is_empty(), "{}: {hits:?}", f.display());
    }
    // The detector itself: it sees the forms it must, and not `core::` or an identifier ending in `std`.
    assert_eq!(std_paths("let v = std::vec::Vec::new();").len(), 1);
    assert_eq!(
        std_paths("use std::fmt;").len() + std_paths("extern crate std;").len(),
        3
    );
    assert_eq!(std_paths("// std::fmt is not used"), Vec::<String>::new());
    assert_eq!(
        std_paths("let x = core::fmt::Error; let y = mystd::a;"),
        Vec::<String>::new()
    );
}

#[test]
fn library_allocates_nothing() {
    // The design returns borrowed slices and iterators and renders through `core::fmt`: no `alloc` crate, no
    // owned collection or string type in `src`.
    let mut files = Vec::new();
    rust_files(&root().join("src"), &mut files);
    for f in files {
        let text = std::fs::read_to_string(&f).expect("read src file");
        for (n, line) in text.lines().enumerate() {
            let t = line.trim_start();
            if t.starts_with("//") {
                continue;
            }
            for word in [
                "extern crate alloc",
                "Vec<",
                "Vec::",
                "String::",
                "Box<",
                "Box::",
                "format!(",
                "to_vec()",
            ] {
                // A word at the start of an identifier or path: `BitString::decode` is not `String::`.
                let hit = t.match_indices(word).any(|(i, _)| {
                    !t[..i]
                        .chars()
                        .next_back()
                        .is_some_and(|c| c.is_alphanumeric() || c == '_')
                });
                assert!(!hit, "{}:{}: {t}", f.display(), n + 1);
            }
        }
    }
}

#[test]
fn unsafe_is_forbidden_by_the_manifest_and_absent_from_the_source() {
    assert!(read("Cargo.toml").contains("unsafe_code = \"forbid\""));
    let mut files = Vec::new();
    rust_files(&root().join("src"), &mut files);
    for f in files {
        let text = std::fs::read_to_string(&f).expect("read src file");
        assert!(
            !text.lines().any(|l| {
                let t = l.trim_start();
                !t.starts_with("//")
                    && (t.starts_with("unsafe ")
                        || t.contains(" unsafe {")
                        || t.contains("unsafe fn"))
            }),
            "{}",
            f.display()
        );
    }
}

#[test]
fn ci_checks_the_berkit_sibling_out_beside_the_repository() {
    // The manifest says `../berkit/crates/berkit`, so every job that runs cargo needs the sibling at `../berkit`.
    let manifest = read("Cargo.toml");
    assert!(
        manifest.contains("berkit = { version = \"0.1.0\", path = \"../berkit/crates/berkit\" }")
    );
    let ci = read(".github/workflows/ci.yml").replace("\r\n", "\n");
    // A job starts at a line indented by exactly two spaces and ending in a colon.
    let mut jobs: Vec<String> = Vec::new();
    let after_jobs = ci
        .split_once(
            "
jobs:
",
        )
        .expect("a jobs table")
        .1;
    for line in after_jobs.lines() {
        let top =
            line.starts_with("  ") && !line.starts_with("   ") && line.trim_end().ends_with(':');
        if top {
            jobs.push(String::new());
        }
        if let Some(j) = jobs.last_mut() {
            j.push_str(line);
            j.push('\n');
        }
    }
    let cargo_jobs: Vec<&String> = jobs.iter().filter(|j| j.contains("cargo ")).collect();
    assert!(cargo_jobs.len() >= 3, "{}", cargo_jobs.len());
    for job in cargo_jobs {
        assert!(
            job.contains("repository: b1tninja-labs/berkit"),
            "a cargo job lacks the berkit checkout: {job}"
        );
        assert!(job.contains("path: berkit"), "{job}");
        assert!(job.contains("working-directory: x509kit"), "{job}");
    }
    assert!(read("AGENTS.md").contains("../berkit"));
}

/// The first `key = "value"` line in `text`, value without quotes.
fn value_of(text: &str, key: &str) -> Option<String> {
    text.lines().find_map(|l| {
        let rest = l.trim().strip_prefix(key)?.trim_start().strip_prefix('=')?;
        Some(rest.split('#').next()?.trim().trim_matches('"').to_owned())
    })
}

#[test]
fn msrv_is_declared_consistently() {
    let manifest = read("Cargo.toml");
    let v = value_of(&manifest, "rust-version").expect("rust-version in Cargo.toml");
    assert_eq!(v, "1.85");
    assert_eq!(value_of(&read("clippy.toml"), "msrv").as_deref(), Some(&*v));
    assert!(read("docs/msrv.md").contains(&format!("**{v}**")));
    assert!(read(".github/workflows/ci.yml").contains(&format!("dtolnay/rust-toolchain@{v}")));
}

/// Dependency entries of a manifest: `(table, line)` for every entry under a `*dependencies` table.
fn dependency_entries(manifest: &str) -> Vec<(String, String)> {
    let mut table = String::new();
    let mut out = Vec::new();
    for line in manifest.lines() {
        let t = line.trim();
        if t.starts_with('[') {
            table = t.trim_matches(|c| c == '[' || c == ']').to_owned();
        } else if table.ends_with("dependencies") && !t.is_empty() && !t.starts_with('#') {
            out.push((table.clone(), t.to_owned()));
        }
    }
    out
}

#[test]
fn manifest_has_no_third_party_dependency() {
    // The only dependencies the plan allows are first-party siblings by path.
    const ALLOWED: [&str; 1] = ["berkit"];
    for (table, line) in dependency_entries(&read("Cargo.toml")) {
        let name = line.split('=').next().unwrap_or("").trim();
        assert!(
            ALLOWED.contains(&name) && line.contains("path ="),
            "{table}: {line} is not a first-party path dependency"
        );
    }
    // The checker sees a registry dependency and a dev-dependency.
    let bad = "[dependencies]\nserde = \"1\"\n[dev-dependencies]\nberkit = { path = \"../berkit\" }\nrand = { path = \"../rand\" }\n";
    let found = dependency_entries(bad);
    assert_eq!(found.len(), 3);
}
