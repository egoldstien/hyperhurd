//! The core refuses encrypted keys by name; decryption lives in the separate package `extras/pemkit-crypt` (ROADMAP M8,
//! `docs/notes/pemkit-crypt.md`). The two stubs that were here (`pbes2_decrypts_an_encrypted_pkcs8_key` and
//! `a_legacy_proc_type_pem_block_is_decrypted`) were filled in as the tests of that package of the same names, and the
//! two tests below keep the boundary between the packages checked from the core's side.

// Test code: narrowing casts on small test values and format arguments kept readable.
#![allow(clippy::pedantic)]

mod support;

use pemkit::KeyError;
use pemkit::key::{self, Options};
use std::path::Path;

fn read(rel: &str) -> String {
    std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(rel))
        .unwrap_or_else(|e| panic!("{rel}: {e}"))
}

#[test]
fn the_core_refuses_by_name_what_the_extra_decrypts() {
    // The two fixtures the core carried since M2, and the ones the extra's oracle run added.
    let mut files = vec![
        "tests/data/p256.enc.pem".to_owned(),
        "tests/data/p256.legacyenc.pem".to_owned(),
    ];
    for entry in std::fs::read_dir(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("extras/pemkit-crypt/tests/data"),
    )
    .expect("the extra's fixtures")
    .flatten()
    {
        let name = entry.file_name().to_string_lossy().into_owned();
        if (name.contains(".enc-") || name.contains(".legacy-") || name.starts_with("genpkey-"))
            && !name.contains(".plain.")
        {
            files.push(format!("extras/pemkit-crypt/tests/data/{name}"));
        }
    }
    assert!(files.len() >= 15, "{files:?}");
    for f in &files {
        let text = read(f);
        assert_eq!(
            key::parse_pem(&text, Options::default()).unwrap_err(),
            KeyError::Encrypted,
            "{f}"
        );
        // Also inside a bundle, as before.
        let bundle = format!("{}{text}", support::P256_PK8);
        assert!(
            key::parse_pem_all(&bundle, Options::default()).is_err(),
            "{f}"
        );
    }
    // The decrypted plain keys are not refused (the control).
    assert!(key::parse_pem(support::P256_PK8, Options::default()).is_ok());
}

/// The dependency entries of a manifest: `(table, line)`.
fn entries(manifest: &str) -> Vec<(String, String)> {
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

fn rust_files(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    for e in std::fs::read_dir(dir).expect("directory").flatten() {
        let p = e.path();
        if p.is_dir() {
            rust_files(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

#[test]
fn the_extra_is_a_detached_package_over_first_party_paths_only() {
    let manifest = read("extras/pemkit-crypt/Cargo.toml");
    // Detached from any workspace above it: an empty `[workspace]` table, so the core's builds never resolve tlskit.
    assert!(
        manifest.lines().any(|l| l.trim() == "[workspace]"),
        "no [workspace] table"
    );
    // Dependencies: exactly pemkit, tlskit and berkit, each by a relative path.
    let deps = entries(&manifest);
    let names: Vec<String> = deps
        .iter()
        .map(|(_, l)| l.split('=').next().unwrap().trim().to_owned())
        .collect();
    assert_eq!(names, ["pemkit", "tlskit", "berkit"], "{deps:?}");
    for (table, line) in &deps {
        assert_eq!(table, "dependencies", "{line}");
        assert!(line.contains("path = \"../"), "{line}");
        assert!(!line.contains("version") && !line.contains("git"), "{line}");
    }
    assert!(manifest.contains("pemkit = { path = \"../..\" }"));
    assert!(manifest.contains("tlskit = { path = \"../../../tlskit\" }"));
    assert!(manifest.contains("berkit = { path = \"../../../berkit/crates/berkit\" }"));
    assert!(manifest.contains("unsafe_code = \"forbid\""));
    assert!(manifest.contains("publish = false"));
    // No unsafe code in its source or tests.
    let mut files = Vec::new();
    rust_files(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("extras/pemkit-crypt/src"),
        &mut files,
    );
    rust_files(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("extras/pemkit-crypt/tests"),
        &mut files,
    );
    assert!(files.len() >= 10, "{files:?}");
    for f in files {
        let text = std::fs::read_to_string(&f).unwrap();
        let code: String = text
            .lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(!code.contains("unsafe"), "{}", f.display());
    }
    // The core's manifest and source still know nothing of it, and `extras/` is not a member of anything.
    let core = read("Cargo.toml");
    assert!(
        !core.contains("tlskit") && !core.contains("pemkit-crypt") && !core.contains("[workspace]")
    );
    // CI: the extras job checks pemkit, tlskit and berkit out side by side and runs the gates in the package.
    let ci = read(".github/workflows/ci.yml");
    let job = &ci[ci.find("  extras:").expect("an extras job")..];
    for needle in [
        "repository: b1tninja-labs/tlskit",
        "repository: b1tninja-labs/berkit",
        "path: pemkit",
        "path: tlskit",
        "path: berkit",
        "working-directory: pemkit/extras/pemkit-crypt",
        "cargo fmt --check",
        "cargo clippy --all-targets -- -D warnings",
        "cargo test",
        "cargo doc --no-deps",
        "RUSTDOCFLAGS: -D warnings",
        "dtolnay/rust-toolchain@1.85",
        "cargo +1.85 build",
    ] {
        assert!(job.contains(needle), "the extras job lacks `{needle}`");
    }
    assert!(
        !job.contains("secrets."),
        "the repositories are public: no token"
    );
}
