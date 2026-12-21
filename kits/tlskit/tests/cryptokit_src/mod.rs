//! Where the `cryptokit` this crate is built from keeps its files, for the tests that read a primitive's source: the
//! registry download, or the checkout a local `[patch]` names. Cargo is asked, so it is always the copy that was built.

use std::path::PathBuf;
use std::process::Command;
use std::sync::OnceLock;

/// The directory of the `cryptokit` package. Only what the package ships is there: `src/`, the readme and the licence.
pub fn dir() -> &'static PathBuf {
    static DIR: OnceLock<PathBuf> = OnceLock::new();
    DIR.get_or_init(|| {
        let out = Command::new(env!("CARGO"))
            .args(["metadata", "--format-version", "1", "--offline"])
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .output()
            .expect("cargo metadata runs");
        assert!(
            out.status.success(),
            "cargo metadata: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let json = String::from_utf8(out.stdout).expect("cargo metadata writes UTF-8");
        // A package object begins with its name and version; a dependency or target of the same name does not.
        let manifest = json
            .split_once(r#""name":"cryptokit","version":"#)
            .and_then(|(_, p)| p.split_once(r#""manifest_path":""#))
            .and_then(|(_, p)| p.split('"').next())
            .expect("cargo metadata lists the cryptokit package");
        PathBuf::from(manifest.replace(r"\\", r"\"))
            .parent()
            .expect("a manifest is in a directory")
            .to_path_buf()
    })
}
