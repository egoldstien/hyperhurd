//! Stubs for the lint rows of `ROADMAP.md`. Each is `#[ignore]`d until its row is built;
//! fill them in, never delete them. Images are hand-built from `docs/sources.md`, none is from a real file.

/// The identifiers a PKCS #7 / DER reader would need; none may appear in `src/`. `signeddata` and `pkix`
/// own that work (`cert.no-pkcs7`). The list is small and named on purpose.
const FORBIDDEN_IDENTIFIERS: &[&str] = &[
    "SignedData",
    "SpcIndirect",
    "SignerInfo",
    "ContentInfo",
    "AlgorithmIdentifier",
    "DigestInfo",
    "DerTag",
    "der::",
    "asn1",
    "pkcs7",
];

#[test]
fn core_does_not_parse_pkcs7_and_has_no_dependencies() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));

    // No dependency tables in the manifest.
    let manifest = std::fs::read_to_string(root.join("Cargo.toml")).unwrap();
    for line in manifest.lines() {
        let l = line.trim();
        assert!(
            !(l.starts_with('[') && l.contains("dependencies")),
            "Cargo.toml must have no dependency table, found {l}"
        );
    }

    // No PKCS #7 / DER identifier in code. Doc and line comments may name them (they say "not parsed"),
    // so comment lines are skipped.
    let mut seen = 0;
    for item in std::fs::read_dir(root.join("src")).unwrap() {
        let path = item.unwrap().path();
        if path.extension().is_none_or(|e| e != "rs") {
            continue;
        }
        seen += 1;
        let text = std::fs::read_to_string(&path).unwrap();
        for (n, line) in text.lines().enumerate() {
            if line.trim_start().starts_with("//") {
                continue;
            }
            for word in FORBIDDEN_IDENTIFIERS {
                assert!(
                    !contains_word(line, word),
                    "{}:{}: `{word}` in code; PKCS #7 and DER belong to signeddata and pkix",
                    path.display(),
                    n + 1
                );
            }
        }
    }
    assert!(seen > 0, "no sources were scanned");
}

#[test]
fn core_has_no_io_and_no_unsafe() {
    // The core is `no_std` (the crate root says so) and uses none of these. Comment lines are skipped.
    const FORBIDDEN: &[&str] = &[
        "std::",
        "extern crate std",
        "unsafe",
        "SystemTime",
        "Instant",
        "getrandom",
        "rand::",
        "File::",
        "TcpStream",
    ];
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let lib = std::fs::read_to_string(root.join("src").join("lib.rs")).unwrap();
    assert!(
        lib.lines().any(|l| l.trim() == "#![no_std]"),
        "src/lib.rs must be #![no_std]"
    );
    let manifest = std::fs::read_to_string(root.join("Cargo.toml")).unwrap();
    assert!(
        manifest.contains("unsafe_code = \"forbid\""),
        "the lint table must forbid unsafe"
    );
    let mut seen = 0;
    for item in std::fs::read_dir(root.join("src")).unwrap() {
        let path = item.unwrap().path();
        if path.extension().is_none_or(|e| e != "rs") {
            continue;
        }
        seen += 1;
        let text = std::fs::read_to_string(&path).unwrap();
        let mut in_tests = false;
        for (n, line) in text.lines().enumerate() {
            // Unit tests inside the crate may use std (`#[cfg(test)]` modules sit at the file end).
            if line.trim() == "#[cfg(test)]" {
                in_tests = true;
            }
            if in_tests || line.trim_start().starts_with("//") {
                continue;
            }
            for word in FORBIDDEN {
                assert!(
                    !contains_word(line, word),
                    "{}:{}: `{word}` in the no-I/O core",
                    path.display(),
                    n + 1
                );
            }
        }
    }
    assert!(seen > 0, "no sources were scanned");
}

/// True when `word` occurs in `line` not preceded by an identifier character, so `der::` does not
/// match `header::`.
fn contains_word(line: &str, word: &str) -> bool {
    line.match_indices(word).any(|(at, _)| {
        line[..at]
            .chars()
            .next_back()
            .is_none_or(|c| !(c.is_alphanumeric() || c == '_'))
    })
}
