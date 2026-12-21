//! Row `sb.hostile.noio`: the core has no file, network, clock or randomness access and no `unsafe`. The lint table
//! (`unsafe_code = "forbid"`) is the compiler's check; this test is the grep that backs it. The test reads files with
//! `std::fs`; the library under test must not.

use std::fs;
use std::path::{Path, PathBuf};

const FORBIDDEN: [&str; 8] = [
    "std::fs",
    "std::net",
    "std::io",
    "std::time",
    "SystemTime",
    "Instant",
    "rand",
    "unsafe",
];

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            rust_files(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

/// Remove `//` comments, block comments and the contents of string and char literals, keeping line structure.
fn code_only(src: &str) -> String {
    let b = src.as_bytes();
    let mut out = String::new();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'/' if b.get(i + 1) == Some(&b'/') => {
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
            }
            b'/' if b.get(i + 1) == Some(&b'*') => {
                let mut depth = 0;
                while i < b.len() {
                    if b[i..].starts_with(b"/*") {
                        depth += 1;
                        i += 2;
                    } else if b[i..].starts_with(b"*/") {
                        depth -= 1;
                        i += 2;
                        if depth == 0 {
                            break;
                        }
                    } else {
                        if b[i] == b'\n' {
                            out.push('\n');
                        }
                        i += 1;
                    }
                }
            }
            b'"' => {
                i += 1;
                while i < b.len() && b[i] != b'"' {
                    if b[i] == b'\\' {
                        i += 1;
                    }
                    if b.get(i) == Some(&b'\n') {
                        out.push('\n');
                    }
                    i += 1;
                }
                i += 1;
            }
            // A char literal ('x', '\\n', '"'), as opposed to a lifetime: a quote closing within a few bytes.
            b'\'' if b.get(i + 1) == Some(&b'\\') || b.get(i + 2) == Some(&b'\'') => {
                i += 2;
                while i < b.len() && b[i] != b'\'' {
                    i += 1;
                }
                i += 1;
            }
            c => {
                out.push(c as char);
                i += 1;
            }
        }
    }
    out
}

/// Words are matched whole where the term is an identifier, so `operand` does not trip `rand`.
fn mentions(code: &str, term: &str) -> bool {
    let is_ident = |c: char| c.is_alphanumeric() || c == '_';
    code.match_indices(term).any(|(at, _)| {
        let before = code[..at].chars().next_back();
        let after = code[at + term.len()..].chars().next();
        !before.is_some_and(is_ident) && !after.is_some_and(is_ident)
    })
}

fn src_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src")
}

#[test]
fn core_has_no_io_and_no_unsafe() {
    let mut files = Vec::new();
    rust_files(&src_dir(), &mut files);
    assert!(files.len() >= 4, "found {files:?}");
    for f in &files {
        let code = code_only(&fs::read_to_string(f).unwrap());
        for term in FORBIDDEN {
            assert!(!mentions(&code, term), "{} mentions `{term}`", f.display());
        }
    }
    let lib = fs::read_to_string(src_dir().join("lib.rs")).unwrap();
    assert!(
        code_only(&lib).contains("#![no_std]"),
        "lib.rs must be #![no_std]"
    );
    let manifest =
        fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml")).unwrap();
    let lints = manifest.split("[lints.rust]").nth(1).expect("lint table");
    let table = lints.split("\n[").next().unwrap();
    assert!(
        table
            .lines()
            .any(|l| l.split_whitespace().collect::<String>() == "unsafe_code=\"forbid\""),
        "Cargo.toml must set unsafe_code = \"forbid\""
    );
}

#[test]
fn the_scanner_sees_what_it_should() {
    // The grep is only worth something if it fires on real uses and skips comments, strings and look-alikes.
    let hit = |s: &str, t: &str| mentions(&code_only(s), t);
    assert!(hit("use std::fs::File;", "std::fs"));
    assert!(hit("fn f() { unsafe { } }", "unsafe"));
    assert!(hit("let t = Instant::now();", "Instant"));
    assert!(hit("use rand::Rng;", "rand"));
    assert!(!hit("// unsafe std::fs\n/* rand */", "unsafe"));
    assert!(!hit("let s = \"std::io rand\";", "rand"));
    assert!(!hit("let operand = 1;", "rand"));
}

#[test]
fn a_quote_char_literal_does_not_hide_the_code_after_it() {
    let code = code_only("let q = '\"'; std::fs::read(x); let s: &'static str = \"x\";");
    assert!(mentions(&code, "std::fs"), "{code}");
    assert!(code.contains("'static"), "{code}");
}
