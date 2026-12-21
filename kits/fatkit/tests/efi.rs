//! Tests of the `fat.efi.*` rows of ROADMAP.md, which names them; layouts and rules are `docs/sources.md` S-facts.

/// Every `.rs` file under `src/`, as (name, text).
fn sources() -> Vec<(String, String)> {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_some_and(|e| e == "rs") {
            out.push((
                path.file_name().unwrap().to_string_lossy().into_owned(),
                std::fs::read_to_string(&path).unwrap(),
            ));
        }
    }
    assert_ne!(out.len(), 0, "no source files found");
    out
}

#[test]
fn boundary_no_efi_constants_in_src() {
    // Needles are assembled so that this file does not contain them either.
    let needles: Vec<String> = vec![
        ["BOOT", "X64"].concat(),
        ["BOOT", "IA32"].concat(),
        ["BOOT", "AA64"].concat(),
        ["C12A", "7328"].concat(),
        ["\\", "EFI", "\\"].concat(),
        ["/", "EFI", "/"].concat(),
        ["EFI System ", "Partition"].concat(),
    ];
    for (file, text) in sources() {
        let text = text.to_ascii_lowercase();
        for needle in &needles {
            assert!(
                !text.contains(needle.to_ascii_lowercase().as_str()),
                "{file} contains `{needle}`: EFI constants belong to diskkit and efikit (fat.efi.boundary)"
            );
        }
    }
}
