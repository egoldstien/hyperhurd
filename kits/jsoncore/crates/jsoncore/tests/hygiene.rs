//! Row `no_unsafe_no_deps`: no dependency, no `unsafe`, and the lint table that forbids both stays in place.

// Helpers here are test code, which the lint table exempts only inside `#[test]` functions.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::case_sensitive_file_extension_comparisons,
    clippy::cast_possible_truncation
)]

use std::fs;
use std::path::{Path, PathBuf};

fn crate_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn workspace_dir() -> PathBuf {
    crate_dir().join("../..")
}

/// The entries (non-blank, non-comment lines) under every table header for which `is_dep_table` holds, as
/// `(header, line)`. Also finds dotted keys such as `[dependencies.foo]` and inline `dependencies = ...` keys.
fn dependency_entries(manifest: &str) -> Vec<(String, String)> {
    let mut found = Vec::new();
    let mut header = String::new();
    let mut in_dep_table = false;
    for raw in manifest.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(h) = line.strip_prefix('[') {
            let h = h
                .trim_start_matches('[')
                .trim_end_matches(']')
                .trim()
                .to_string();
            let last = h.rsplit('.').next().unwrap_or("");
            let any = h.split('.').any(|part| is_dep_key(part.trim_matches('"')));
            in_dep_table = any;
            // `[dependencies.foo]` is itself an entry, whatever its body holds.
            if any && !is_dep_key(last.trim_matches('"')) {
                found.push((h.clone(), String::from("(dotted table)")));
            }
            header = h;
            continue;
        }
        if in_dep_table {
            found.push((header.clone(), line.to_string()));
        } else if let Some((key, _)) = line.split_once('=') {
            if is_dep_key(key.trim()) {
                found.push((header.clone(), line.to_string()));
            }
        }
    }
    found
}

fn is_dep_key(k: &str) -> bool {
    matches!(
        k,
        "dependencies" | "dev-dependencies" | "build-dependencies"
    )
}

#[test]
fn detector_sees_dependencies() {
    assert_eq!(dependency_entries("[package]\nname = \"x\"\n").len(), 0);
    assert_eq!(dependency_entries("[dependencies]\n# nothing\n").len(), 0);
    assert_eq!(
        dependency_entries("[dependencies]\nserde = \"1\"\n").len(),
        1
    );
    assert_eq!(
        dependency_entries("[dev-dependencies]\nrand = \"0.8\"\n").len(),
        1
    );
    assert_eq!(
        dependency_entries("[build-dependencies]\ncc = \"1\"\n").len(),
        1
    );
    assert_eq!(
        dependency_entries("[target.'cfg(unix)'.dependencies]\nlibc = \"0.2\"\n").len(),
        1
    );
    assert_eq!(
        dependency_entries("[workspace.dependencies]\nserde = \"1\"\n").len(),
        1
    );
    assert_eq!(
        dependency_entries("[dependencies.serde]\nversion = \"1\"\n").len(),
        2
    );
    assert_eq!(
        dependency_entries("[package]\ndependencies = { a = \"1\" }\n").len(),
        1
    );
}

#[test]
fn no_manifest_lists_a_dependency() {
    for path in [
        workspace_dir().join("Cargo.toml"),
        crate_dir().join("Cargo.toml"),
    ] {
        let text = fs::read_to_string(&path).expect("manifest");
        let found = dependency_entries(&text);
        assert!(
            found.is_empty(),
            "{}: dependency entries {found:?}",
            path.display()
        );
    }
}

#[test]
fn lockfile_holds_only_this_crate() {
    let lock = fs::read_to_string(workspace_dir().join("Cargo.lock")).expect("Cargo.lock");
    let packages = lock.lines().filter(|l| l.trim() == "[[package]]").count();
    assert_eq!(packages, 1, "Cargo.lock lists {packages} packages");
    assert!(
        !lock.contains("source ="),
        "Cargo.lock names a registry source"
    );
}

/// Source with comments and string/char literals blanked, so only code tokens remain.
fn code_only(src: &str) -> String {
    let b: Vec<char> = src.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        let next = b.get(i + 1).copied();
        if c == '/' && next == Some('/') {
            while i < b.len() && b[i] != '\n' {
                i += 1;
            }
        } else if c == '/' && next == Some('*') {
            let mut depth = 1;
            i += 2;
            while i < b.len() && depth > 0 {
                if b[i] == '/' && b.get(i + 1) == Some(&'*') {
                    depth += 1;
                    i += 2;
                } else if b[i] == '*' && b.get(i + 1) == Some(&'/') {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            out.push(' ');
        } else if c == 'r' && matches!(next, Some('"' | '#')) && is_raw_start(&b, i) {
            let mut j = i + 1;
            let mut hashes = 0;
            while b.get(j) == Some(&'#') {
                hashes += 1;
                j += 1;
            }
            j += 1; // opening quote
            loop {
                if j >= b.len() {
                    break;
                }
                if b[j] == '"' && (0..hashes).all(|k| b.get(j + 1 + k) == Some(&'#')) {
                    j += 1 + hashes;
                    break;
                }
                j += 1;
            }
            i = j;
            out.push(' ');
        } else if c == '"' {
            i += 1;
            while i < b.len() && b[i] != '"' {
                i += if b[i] == '\\' { 2 } else { 1 };
            }
            i += 1;
            out.push(' ');
        } else {
            out.push(c);
            i += 1;
        }
    }
    out
}

fn is_raw_start(b: &[char], i: usize) -> bool {
    let mut j = i + 1;
    while b.get(j) == Some(&'#') {
        j += 1;
    }
    b.get(j) == Some(&'"') && (i == 0 || !(b[i - 1].is_alphanumeric() || b[i - 1] == '_'))
}

fn has_unsafe_token(src: &str) -> bool {
    code_only(src)
        .split(|c: char| !(c.is_alphanumeric() || c == '_'))
        .any(|w| w == "unsafe")
}

#[test]
fn unsafe_detector_works() {
    assert!(has_unsafe_token("unsafe fn f() {}"));
    assert!(has_unsafe_token("fn f() { unsafe { g() } }"));
    assert!(has_unsafe_token("unsafe impl Send for X {}"));
    assert!(!has_unsafe_token("// unsafe is forbidden\nfn f() {}"));
    assert!(!has_unsafe_token(
        "/* unsafe /* nested */ unsafe */ fn f() {}"
    ));
    assert!(!has_unsafe_token("fn f() -> &'static str { \"unsafe\" }"));
    assert!(!has_unsafe_token(
        "fn f() -> &'static str { r#\"unsafe \" unsafe\"# }"
    ));
    assert!(!has_unsafe_token("fn unsafely() {}"));
    assert!(!has_unsafe_token("#![forbid(unsafe_code)]"));
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).expect("read_dir") {
        let path = entry.expect("entry").path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

#[test]
fn src_has_no_unsafe_token() {
    let mut files = Vec::new();
    rust_files(&crate_dir().join("src"), &mut files);
    assert!(files.len() >= 6, "found only {} source files", files.len());
    for f in files {
        let text = fs::read_to_string(&f).expect("source");
        assert!(
            !has_unsafe_token(&text),
            "{} contains `unsafe`",
            f.display()
        );
    }
}

#[test]
fn lint_table_forbids_unsafe_and_denies_panics() {
    let root = fs::read_to_string(workspace_dir().join("Cargo.toml")).expect("manifest");
    let rust = section(&root, "[workspace.lints.rust]");
    assert!(
        rust.iter().any(|l| squash(l) == "unsafe_code=\"forbid\""),
        "workspace lints must forbid unsafe_code: {rust:?}"
    );
    let clippy = section(&root, "[workspace.lints.clippy]");
    for lint in ["unwrap_used", "expect_used", "panic", "indexing_slicing"] {
        let want = format!("{lint}=\"deny\"");
        assert!(
            clippy.iter().any(|l| squash(l) == want),
            "workspace lints must deny {lint}: {clippy:?}"
        );
    }
    let member = fs::read_to_string(crate_dir().join("Cargo.toml")).expect("manifest");
    let lints = section(&member, "[lints]");
    assert!(
        lints.iter().any(|l| squash(l) == "workspace=true"),
        "the crate must inherit the workspace lint table: {lints:?}"
    );
}

fn squash(s: &str) -> String {
    s.split('#')
        .next()
        .unwrap_or("")
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect()
}

/// The lines of one table, up to the next header.
fn section(manifest: &str, header: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut inside = false;
    for line in manifest.lines() {
        let t = line.trim();
        if t.starts_with('[') {
            inside = t == header;
        } else if inside && !t.is_empty() && !t.starts_with('#') {
            out.push(t.to_string());
        }
    }
    out
}

#[test]
fn row_no_unsafe_no_deps() {
    let member = fs::read_to_string(crate_dir().join("Cargo.toml")).expect("manifest");
    assert_eq!(dependency_entries(&member).len(), 0);
    let mut files = Vec::new();
    rust_files(&crate_dir().join("src"), &mut files);
    assert!(
        files
            .iter()
            .all(|f| !has_unsafe_token(&fs::read_to_string(f).expect("source")))
    );
}
