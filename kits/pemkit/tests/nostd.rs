//! Build constraints that CI also checks, repeated as tests so a plain `cargo test` catches them: the library is
//! `no_std`, nothing in `src` names `std`, the dependency tables hold only the sibling first-party crate `berkit`, CI
//! checks that sibling out beside pemkit, and the MSRV is declared the same way everywhere.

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

#[test]
fn sibling_berkit_is_declared_by_relative_path_and_checked_out_in_ci() {
    let manifest = read("Cargo.toml");
    let entries = dependency_entries(&manifest);
    assert_eq!(entries.len(), 1, "{entries:?}");
    // The path is the sibling convention, relative to this directory; no absolute path and no `..` beyond it.
    assert!(
        entries[0].1.contains("path = \"../berkit/crates/berkit\""),
        "{}",
        entries[0].1
    );
    // Every CI job that runs cargo checks berkit out beside this repository, into ../berkit.
    let ci = read(".github/workflows/ci.yml");
    let jobs = ci.matches("runs-on:").count();
    assert!(jobs >= 3, "{jobs} jobs");
    assert_eq!(ci.matches("repository: b1tninja-labs/berkit").count(), jobs);
    assert_eq!(ci.matches("path: berkit").count(), jobs);
    assert_eq!(ci.matches("path: pemkit").count(), jobs);
    assert!(ci.contains("working-directory: pemkit"));
    // AGENTS.md says so too.
    assert!(read("AGENTS.md").contains("sibling checkout"));
}

#[test]
fn nothing_in_src_names_tlskit() {
    // pemkit returns neutral structs and must not depend on tlskit, in the manifest or in a path.
    let mut files = Vec::new();
    rust_files(&root().join("src"), &mut files);
    for f in files {
        let text = std::fs::read_to_string(&f).expect("read src file");
        let code: String = text
            .lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join(
                "
",
            );
        assert!(!code.contains("tlskit"), "{}", f.display());
    }
    assert!(!read("Cargo.toml").contains("tlskit"));
}

#[test]
fn unsafe_is_forbidden_by_the_lint_table_and_absent_from_src() {
    assert!(read("Cargo.toml").contains("unsafe_code = \"forbid\""));
    let mut files = Vec::new();
    rust_files(&root().join("src"), &mut files);
    for f in files {
        let text = std::fs::read_to_string(&f).expect("read src file");
        let code: String = text
            .lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join(
                "
",
            );
        assert!(!code.contains("unsafe"), "{}", f.display());
    }
}
