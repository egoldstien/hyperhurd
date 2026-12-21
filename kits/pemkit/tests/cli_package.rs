//! The command line package `extras/pemkit-cli` is detached from the core: the boundary is checked from the core's side.

use std::path::Path;

fn read(rel: &str) -> String {
    std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(rel))
        .unwrap_or_else(|e| panic!("{rel}: {e}"))
}

fn rust_files(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("directory").flatten() {
        let p = entry.path();
        if p.is_dir() {
            rust_files(&p, out);
        } else if p.extension().is_some_and(|e| e == "rs") {
            out.push(p);
        }
    }
}

#[test]
fn the_cli_is_a_detached_package_over_first_party_paths_only() {
    let manifest = read("extras/pemkit-cli/Cargo.toml");
    assert!(
        manifest.lines().any(|l| l.trim() == "[workspace]"),
        "no [workspace] table"
    );
    // The dependency table: exactly pemkit, pemkit-crypt and tlskit, each by a relative path and nothing else.
    let deps: Vec<&str> = manifest
        .split("[dependencies]")
        .nth(1)
        .expect("a [dependencies] table")
        .lines()
        .skip(1)
        .take_while(|l| !l.trim_start().starts_with('['))
        .filter(|l| l.contains('=') && !l.trim_start().starts_with('#'))
        .collect();
    let names: Vec<&str> = deps
        .iter()
        .map(|l| l.split('=').next().unwrap().trim())
        .collect();
    assert_eq!(names, ["pemkit", "pemkit-crypt", "tlskit"], "{deps:?}");
    for l in &deps {
        assert!(l.contains("path = \"../"), "{l}");
        assert!(!l.contains("version") && !l.contains("git"), "{l}");
    }
    assert!(manifest.contains("pemkit = { path = \"../..\" }"));
    assert!(manifest.contains("pemkit-crypt = { path = \"../pemkit-crypt\" }"));
    assert!(manifest.contains("tlskit = { path = \"../../../tlskit\" }"));
    assert!(manifest.contains("unsafe_code = \"forbid\""));
    assert!(manifest.contains("publish = false"));
    // The binary is `pemkit`; the package ships source and manifest only (no fixture, no test).
    assert!(manifest.contains("[[bin]]\nname = \"pemkit\""));
    assert!(manifest.contains("include = [\"src/**/*.rs\", \"Cargo.toml\"]"));
    // No unsafe code in its source or tests, and a panic hook in the binary.
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("extras/pemkit-cli");
    let mut files = Vec::new();
    rust_files(&root.join("src"), &mut files);
    rust_files(&root.join("tests"), &mut files);
    assert!(files.len() >= 12, "{files:?}");
    for f in files {
        let text = std::fs::read_to_string(&f).unwrap();
        let code: String = text
            .lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(!code.contains("unsafe"), "{}", f.display());
    }
    assert!(read("extras/pemkit-cli/src/main.rs").contains("std::panic::set_hook"));
    // The core's manifest and source know nothing of it.
    assert!(!read("Cargo.toml").contains("pemkit-cli"));
    let mut core = Vec::new();
    rust_files(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut core,
    );
    for f in core {
        assert!(
            !std::fs::read_to_string(&f).unwrap().contains("pemkit-cli"),
            "{}",
            f.display()
        );
    }
    // CI: its own job, side-by-side checkouts, the five gates, no token.
    let ci = read(".github/workflows/ci.yml");
    let job = &ci[ci.find("  cli:").expect("a cli job")..];
    for needle in [
        "repository: b1tninja-labs/tlskit",
        "repository: b1tninja-labs/berkit",
        "working-directory: pemkit/extras/pemkit-cli",
        "cargo fmt --check",
        "cargo clippy --all-targets -- -D warnings",
        "cargo test",
        "cargo doc --no-deps",
        "RUSTDOCFLAGS: -D warnings",
        "dtolnay/rust-toolchain@1.85",
        "cargo +1.85 build",
    ] {
        assert!(job.contains(needle), "the cli job lacks `{needle}`");
    }
    assert!(!job.contains("secrets."));
}
