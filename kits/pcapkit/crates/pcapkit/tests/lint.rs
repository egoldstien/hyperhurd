//! `hostile.noio`: nothing under `src/` names a socket, file, clock, process or randomness API, or `unsafe`.
//! `std::io::Read` and `std::io::Write`, over streams the caller opens, are allowed.

use std::path::{Path, PathBuf};

/// Names that must not appear anywhere in code.
const NAMES: &[&str] = &[
    "unsafe",
    // Sockets.
    "TcpStream",
    "TcpListener",
    "UdpSocket",
    "ToSocketAddrs",
    "UnixStream",
    "UnixListener",
    "UnixDatagram",
    // Files and standard streams.
    "File",
    "OpenOptions",
    "read_dir",
    "read_to_string",
    "include_bytes",
    "stdin",
    "stdout",
    // Clocks.
    "SystemTime",
    "Instant",
    "UNIX_EPOCH",
    // Randomness, including the seeded hash containers.
    "RandomState",
    "DefaultHasher",
    "HashMap",
    "HashSet",
    "getrandom",
    "rand",
];

/// Modules that must not be imported or used as a path.
const MODULES: &[&str] = &["fs", "env", "process", "thread", "os"];

/// The identifiers and punctuation of `source`, without comments and the contents of string literals.
fn tokens(source: &str) -> Vec<String> {
    let chars: Vec<char> = source.chars().collect();
    let at = |i: usize| chars.get(i).copied().unwrap_or('\0');
    let word = |c: char| c.is_alphanumeric() || c == '_';
    let mut out = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        let c = at(i);
        if c == '/' && at(i + 1) == '/' {
            while i < chars.len() && at(i) != '\n' {
                i += 1;
            }
        } else if c == '/' && at(i + 1) == '*' {
            i += 2;
            while i < chars.len() && !(at(i) == '*' && at(i + 1) == '/') {
                i += 1;
            }
            i += 2;
        } else if c == '"' {
            i += 1;
            while i < chars.len() && at(i) != '"' {
                i += if at(i) == '\\' { 2 } else { 1 };
            }
            i += 1;
        } else if c == '\'' && at(i + 1) == '"' && at(i + 2) == '\'' {
            i += 3;
        } else if c == ':' && at(i + 1) == ':' {
            out.push("::".to_owned());
            i += 2;
        } else if word(c) {
            let start = i;
            while word(at(i)) {
                i += 1;
            }
            out.push(chars[start..i].iter().collect());
        } else {
            if !c.is_whitespace() {
                out.push(c.to_string());
            }
            i += 1;
        }
    }
    out
}

fn violations(source: &str) -> Vec<String> {
    let tokens = tokens(source);
    let mut found = Vec::new();
    let mut in_use = false;
    for (i, token) in tokens.iter().enumerate() {
        match token.as_str() {
            "use" => in_use = true,
            ";" => in_use = false,
            _ => {}
        }
        let next_is_path = tokens.get(i + 1).is_some_and(|t| t == "::");
        let after_path = i > 0 && tokens[i - 1] == "::";
        let module = MODULES.contains(&token.as_str());
        if NAMES.contains(&token.as_str()) || (module && (in_use || next_is_path || after_path)) {
            found.push(token.clone());
        }
    }
    found
}

fn sources(directory: &Path, into: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            sources(&path, into);
        } else if path.extension().is_some_and(|e| e == "rs") {
            into.push(path);
        }
    }
}

#[test]
fn the_library_does_no_io_and_has_no_unsafe() {
    let mut files = Vec::new();
    sources(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut files,
    );
    for expected in ["lib.rs", "flow.rs", "link.rs", "reader.rs"] {
        assert!(files.iter().any(|f| f.ends_with(expected)), "{expected}");
    }
    for file in files {
        let source = std::fs::read_to_string(&file).unwrap();
        assert_eq!(violations(&source), [""; 0], "{}", file.display());
    }
}

#[test]
fn the_scan_finds_what_it_forbids() {
    for bad in [
        "use std::fs;",
        "use std::{\n    fs,\n    io,\n};",
        "fn f() { std::fs::read(p); }",
        "fn f() { std::env::var(\"A\"); }",
        "use std::process::Command;",
        "use std::net::{IpAddr, TcpStream};",
        "fn f(a: std::net::UdpSocket) {}",
        "fn f() { let _ = File::open(p); }",
        "use std::time::SystemTime;",
        "fn f() { Instant::now(); }",
        "use std::collections::HashMap;",
        "fn f() { unsafe { g() } }",
        "const Q: char = '\"'; unsafe fn f() {}",
    ] {
        assert!(!violations(bad).is_empty(), "missed: {bad}");
    }
    for good in [
        "use std::io::{Read, Write};",
        "use std::net::IpAddr;",
        "use std::time::Duration;",
        "// unsafe File SystemTime\n/* std::fs */\n/// HashMap\nfn f() {}",
        "const S: &str = \"unsafe \\\" File\";",
        "const N: &str = env!(\"CARGO_PKG_NAME\");",
        "struct S { os: u8, process: u8 }",
    ] {
        assert_eq!(violations(good), [""; 0], "false alarm: {good}");
    }
}
