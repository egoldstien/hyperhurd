//! Core: `ByteSource`, `Slice`, hostile input (`core.*`, M1).
//! Every image here is hand-built; no specification gives a vector for a byte source.
//! `#[ignore]`d stubs keep their ROADMAP.md row id and are filled in when the row is built, never deleted.

use diskkit::part::ByteRange;
use diskkit::readers::{Caps, GptCaps, read_apm, read_gpt, read_mbr};
use diskkit::source::Error;
use diskkit::{ByteSource, Slice};

fn bytes() -> Vec<u8> {
    (0u8..16).collect()
}

#[test]
fn byte_slice_exact_read() {
    let data = bytes();
    let src: &[u8] = &data;
    assert_eq!(ByteSource::len(src), 16);
    assert!(!ByteSource::is_empty(src));
    let mut buf = [0u8; 4];
    src.read_at(3, &mut buf).unwrap();
    assert_eq!(buf, [3, 4, 5, 6]);
    // The last byte, the whole source and an empty read at the end are all in range.
    let mut one = [0u8; 1];
    src.read_at(15, &mut one).unwrap();
    assert_eq!(one, [15]);
    let mut all = [0u8; 16];
    src.read_at(0, &mut all).unwrap();
    assert_eq!(&all[..], &data[..]);
    src.read_at(16, &mut []).unwrap();
}

#[test]
fn read_past_end_is_an_error() {
    let data = bytes();
    let src: &[u8] = &data;
    let mut buf = [0u8; 4];
    assert_eq!(
        src.read_at(13, &mut buf),
        Err(Error::OutOfRange { offset: 13, len: 4 })
    );
    assert!(src.read_at(16, &mut [0u8; 1]).is_err());
    assert!(src.read_at(17, &mut []).is_err());
    // A failed read leaves the buffer untouched.
    assert_eq!(buf, [0; 4]);
}

#[test]
fn slice_reads_stay_inside() {
    let data = bytes();
    let slice = Slice::new(&data[..], 4, 8).unwrap();
    assert_eq!(slice.len(), 8);
    assert_eq!(slice.offset(), 4);
    let mut buf = [0u8; 3];
    slice.read_at(0, &mut buf).unwrap();
    assert_eq!(buf, [4, 5, 6]);
    slice.read_at(5, &mut buf).unwrap();
    assert_eq!(buf, [9, 10, 11]);
    // Bytes 12.. exist in the parent but not in the window.
    let mut buf = [0u8; 3];
    assert_eq!(
        slice.read_at(6, &mut buf),
        Err(Error::OutOfRange { offset: 6, len: 3 })
    );
    assert!(slice.read_at(9, &mut []).is_err());
    slice.read_at(8, &mut []).unwrap();
    // Windows nest, and a window may end exactly at the parent's end.
    let inner = Slice::new(&slice, 2, 6).unwrap();
    let mut two = [0u8; 2];
    inner.read_at(4, &mut two).unwrap();
    assert_eq!(two, [10, 11]);
    assert!(inner.read_at(5, &mut two).is_err());
    let tail = Slice::new(&data[..], 8, 8).unwrap();
    assert_eq!(tail.len(), 8);
    // A range from the partition arithmetic gives the same window.
    let by_range = Slice::from_range(&data[..], ByteRange { offset: 4, len: 8 }).unwrap();
    let mut b = [0u8; 8];
    by_range.read_at(0, &mut b).unwrap();
    assert_eq!(&b[..], &data[4..12]);
}

#[test]
fn slice_overflow_is_an_error() {
    let data = bytes();
    let src = &data[..];
    assert!(Slice::new(src, u64::MAX, 1).is_err());
    assert!(Slice::new(src, 1, u64::MAX).is_err());
    assert!(Slice::new(src, 8, 9).is_err());
    assert!(Slice::new(src, 17, 0).is_err());
    assert!(Slice::new(src, 16, 0).is_ok());
    assert!(Slice::new(src, 0, 17).is_err());
    let r = ByteRange {
        offset: u64::MAX,
        len: 2,
    };
    assert!(Slice::from_range(src, r).is_err());
}

#[test]
fn crafted_tables_error_without_allocating() {
    // (offset, len) pairs a hostile table could hold. A read is bounded by the caller's buffer, so a huge `len` is
    // never turned into an allocation: it is checked first and refused. Neither source here has an allocating path.
    let crafted: [(u64, u64); 8] = [
        (u64::MAX, u64::MAX),
        (u64::MAX, 1),
        (0, u64::MAX),
        (1, u64::MAX),
        (u64::MAX - 1, 2),
        (u64::MAX / 2 + 1, u64::MAX / 2 + 1),
        (17, 0),
        (16, 1),
    ];
    let data = bytes();
    let src: &[u8] = &data;
    let window = Slice::new(src, 4, 8).unwrap();
    for (offset, len) in crafted {
        assert!(Slice::new(src, offset, len).is_err(), "{offset} {len}");
        assert!(
            Slice::from_range(window, ByteRange { offset, len }).is_err(),
            "{offset} {len}"
        );
    }
    // Reads at the top of the offset range with real buffers, including one that would wrap.
    for offset in [u64::MAX, u64::MAX - 1, u64::MAX - 15, 17] {
        let mut buf = [0u8; 16];
        assert!(src.read_at(offset, &mut buf).is_err(), "{offset}");
        assert!(window.read_at(offset, &mut buf).is_err(), "{offset}");
        assert!(src.read_at(offset, &mut buf[..1]).is_err(), "{offset}");
        assert!(window.read_at(offset, &mut buf[..1]).is_err(), "{offset}");
    }
}

/// Bit-by-bit CRC-32 (reflected 0xEDB88320), independent of the crate's table.
fn crc_reference(data: &[u8]) -> u32 {
    let mut c = 0xFFFF_FFFFu32;
    for &b in data {
        c ^= u32::from(b);
        for _ in 0..8 {
            c = if c & 1 != 0 {
                0xEDB8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
        }
    }
    !c
}

fn put(buf: &mut [u8], off: usize, bytes: &[u8]) {
    buf[off..off + bytes.len()].copy_from_slice(bytes);
}

/// 16 blocks: an MBR with one primary and one extended partition holding two EBRs (hand-built from
/// `docs/sources.md`; the MBR byte order and extended rules carry the caveats recorded there).
fn sweep_mbr() -> Vec<u8> {
    let mut img = vec![0u8; 16 * 512];
    let rec = |img: &mut [u8], lba: usize, slot: usize, os: u8, start: u32, size: u32| {
        let o = lba * 512 + 446 + 16 * slot;
        img[o + 4] = os;
        put(img, o + 8, &start.to_le_bytes());
        put(img, o + 12, &size.to_le_bytes());
    };
    for lba in [0, 6, 9] {
        img[lba * 512 + 510] = 0x55;
        img[lba * 512 + 511] = 0xAA;
    }
    rec(&mut img, 0, 0, 0x83, 1, 4);
    rec(&mut img, 0, 1, 0x05, 6, 9);
    rec(&mut img, 6, 0, 0x83, 1, 2);
    rec(&mut img, 6, 1, 0x05, 3, 6);
    rec(&mut img, 9, 0, 0x83, 1, 2);
    img
}

/// 16 blocks: a Driver Descriptor Record and a three-entry Apple Partition Map (byte order assumed, see
/// `docs/sources.md`).
fn sweep_apm() -> Vec<u8> {
    let mut img = vec![0u8; 16 * 512];
    put(&mut img, 0, &0x4552u16.to_be_bytes());
    put(&mut img, 2, &512u16.to_be_bytes());
    put(&mut img, 4, &16u32.to_be_bytes());
    for (lba, start, count, ty) in [
        (1usize, 1u32, 3u32, "Apple_partition_map"),
        (2, 4, 6, "Apple_HFS"),
        (3, 10, 6, "Apple_Free"),
    ] {
        let o = lba * 512;
        put(&mut img, o, &0x504Du16.to_be_bytes());
        put(&mut img, o + 4, &3u32.to_be_bytes());
        put(&mut img, o + 8, &start.to_be_bytes());
        put(&mut img, o + 12, &count.to_be_bytes());
        put(&mut img, o + 48, ty.as_bytes());
    }
    img
}

/// 16 blocks of 512: a GPT with four 128-byte entries (two used), primary at LBA 1 and backup at LBA 15.
fn sweep_gpt() -> Vec<u8> {
    let mut img = vec![0u8; 16 * 512];
    let mut array = vec![0u8; 512];
    for (i, (start, end)) in [(3u64, 5u64), (7, 9)].into_iter().enumerate() {
        put(&mut array, i * 128, &[0x28; 16]);
        put(
            &mut array,
            i * 128 + 16,
            &[0x30 + u8::try_from(i).unwrap(); 16],
        );
        put(&mut array, i * 128 + 32, &start.to_le_bytes());
        put(&mut array, i * 128 + 40, &end.to_le_bytes());
    }
    let acrc = crc_reference(&array);
    put(&mut img, 2 * 512, &array);
    put(&mut img, 14 * 512, &array);
    for (my, alt, arr) in [(1u64, 15u64, 2u64), (15, 1, 14)] {
        let o = usize::try_from(my).unwrap() * 512;
        put(&mut img, o, b"EFI PART");
        put(&mut img, o + 8, &0x0001_0000u32.to_le_bytes());
        put(&mut img, o + 12, &92u32.to_le_bytes());
        put(&mut img, o + 24, &my.to_le_bytes());
        put(&mut img, o + 32, &alt.to_le_bytes());
        put(&mut img, o + 40, &3u64.to_le_bytes());
        put(&mut img, o + 48, &13u64.to_le_bytes());
        put(&mut img, o + 56, &[0x11; 16]);
        put(&mut img, o + 72, &arr.to_le_bytes());
        put(&mut img, o + 80, &4u32.to_le_bytes());
        put(&mut img, o + 84, &128u32.to_le_bytes());
        put(&mut img, o + 88, &acrc.to_le_bytes());
        let crc = crc_reference(&img[o..o + 92]);
        put(&mut img, o + 16, &crc.to_le_bytes());
    }
    img
}

/// Runs the three readers on `bytes` and checks every returned range lies inside it. A panic fails the test.
fn read_all_and_check(bytes: &[u8]) -> usize {
    let len = bytes.len() as u64;
    let inside = |r: &ByteRange| r.offset.checked_add(r.len).is_some_and(|e| e <= len);
    let mut ranges = 0;
    if let Ok(t) = read_mbr(bytes, Caps::default()) {
        assert!(t.primaries.iter().all(|p| inside(&p.range)));
        assert!(t.logicals.iter().all(inside));
        ranges += t.primaries.len() + t.logicals.len();
    }
    if let Ok(t) = read_apm(bytes, Caps::default()) {
        assert!(t.partitions.iter().all(inside));
        ranges += t.partitions.len();
    }
    if let Ok(t) = read_gpt(bytes, 512, GptCaps::default()) {
        assert!(t.partitions.iter().all(|(_, r)| inside(r)));
        ranges += t.partitions.len();
    }
    ranges
}

#[test]
fn truncation_and_bitflip_sweep_never_panics() {
    let images = [sweep_mbr(), sweep_apm(), sweep_gpt()];
    // The untouched images parse, so the sweep starts from something the readers accept.
    assert_eq!(
        read_mbr(&images[0][..], Caps::default())
            .unwrap()
            .logicals
            .len(),
        2
    );
    assert_eq!(
        read_apm(&images[1][..], Caps::default())
            .unwrap()
            .partitions
            .len(),
        2
    );
    assert_eq!(
        read_gpt(&images[2][..], 512, GptCaps::default())
            .unwrap()
            .partitions
            .len(),
        2
    );
    for img in &images {
        assert!(read_all_and_check(img) > 0);
        // Truncation at every length, from nothing to the whole image.
        for len in 0..=img.len() {
            read_all_and_check(&img[..len]);
        }
        // Every bit of every byte flipped once, on the whole image.
        let mut c = img.clone();
        for i in 0..c.len() {
            for bit in 0..8 {
                c[i] ^= 1 << bit;
                read_all_and_check(&c);
                c[i] ^= 1 << bit;
            }
        }
    }
}

/// True when a raw string (`r"`, `r#`, `br"`, `br#`) starts at `i` and is not the tail of an identifier.
fn is_raw_string_start(c: &[char], i: usize) -> bool {
    if i > 0 && (c[i - 1].is_alphanumeric() || c[i - 1] == '_') {
        return false;
    }
    let mut j = i + 1;
    match c[i] {
        'r' => {}
        'b' if c.get(j) == Some(&'r') => j += 1,
        _ => return false,
    }
    while c.get(j) == Some(&'#') {
        j += 1;
    }
    c.get(j) == Some(&'"')
}

/// The source with comments and string and character literals blanked out, so a word in a doc comment or a message
/// cannot match and a word in code cannot hide behind either. Line structure is kept. Handles nested block comments,
/// raw strings (`r#"..."#`, `br"..."`), escapes, and tells a lifetime from a character literal.
fn strip_comments_and_literals(src: &str) -> String {
    let c: Vec<char> = src.chars().collect();
    let mut out = String::with_capacity(src.len());
    let mut i = 0;
    let blank = |out: &mut String, ch: char| out.push(if ch == '\n' { '\n' } else { ' ' });
    while i < c.len() {
        let ch = c[i];
        let next = c.get(i + 1).copied();
        if ch == '/' && next == Some('/') {
            while i < c.len() && c[i] != '\n' {
                i += 1;
            }
        } else if ch == '/' && next == Some('*') {
            let mut depth = 0;
            while i < c.len() {
                if c[i] == '/' && c.get(i + 1) == Some(&'*') {
                    depth += 1;
                    i += 2;
                } else if c[i] == '*' && c.get(i + 1) == Some(&'/') {
                    depth -= 1;
                    i += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    blank(&mut out, c[i]);
                    i += 1;
                }
            }
            out.push(' ');
        } else if is_raw_string_start(&c, i) {
            let mut j = i + 1;
            if ch == 'b' {
                j += 1;
            }
            let mut hashes = 0;
            while c[j] == '#' {
                hashes += 1;
                j += 1;
            }
            j += 1; // the opening quote
            loop {
                if j >= c.len() {
                    break;
                }
                if c[j] == '"' && (0..hashes).all(|k| c.get(j + 1 + k) == Some(&'#')) {
                    j += 1 + hashes;
                    break;
                }
                j += 1;
            }
            out.push(' ');
            i = j;
        } else if ch == '"' {
            i += 1;
            while i < c.len() && c[i] != '"' {
                if c[i] == '\\' {
                    i += 1;
                }
                i += 1;
            }
            i += 1;
            out.push(' ');
        } else if ch == '\'' {
            // `'\n'` and `'x'` are literals; `'a` (no closing quote two on) is a lifetime or label.
            if next == Some('\\') {
                i += 2;
                while i < c.len() && c[i] != '\'' {
                    i += 1;
                }
                i += 1;
                out.push(' ');
            } else if c.get(i + 2) == Some(&'\'') {
                i += 3;
                out.push(' ');
            } else {
                out.push(ch);
                i += 1;
            }
        } else {
            out.push(ch);
            i += 1;
        }
    }
    out
}

/// Identifiers, `::`, and every other non-space character as its own token.
fn tokens(stripped: &str) -> Vec<String> {
    let c: Vec<char> = stripped.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < c.len() {
        if c[i].is_alphanumeric() || c[i] == '_' {
            let s = i;
            while i < c.len() && (c[i].is_alphanumeric() || c[i] == '_') {
                i += 1;
            }
            out.push(c[s..i].iter().collect());
        } else if c[i] == ':' && c.get(i + 1) == Some(&':') {
            out.push("::".to_string());
            i += 2;
        } else {
            if !c[i].is_whitespace() {
                out.push(c[i].to_string());
            }
            i += 1;
        }
    }
    out
}

/// Standard-library modules that reach the outside world. `fs`, `io`, `path` and `os` are allowed in the adapter only.
const DENIED_MODULES: [&str; 9] = [
    "fs", "io", "net", "path", "process", "env", "time", "thread", "os",
];
const ADAPTER_MODULES: [&str; 4] = ["fs", "io", "path", "os"];
/// Words that are refused wherever they appear as a whole identifier in code.
const DENIED_WORDS: [&str; 10] = [
    "unsafe",
    "SystemTime",
    "Instant",
    "rand",
    "TcpStream",
    "TcpListener",
    "UdpSocket",
    "Command",
    "Stdin",
    "Stdout",
];
/// Refused outside the adapter.
const FILE_WORDS: [&str; 2] = ["File", "OpenOptions"];

/// What in `src` (a file's text) breaks the no-I/O rule; `adapter` is true for `src/file.rs` only.
fn io_violations(src: &str, adapter: bool) -> Vec<String> {
    let toks = tokens(&strip_comments_and_literals(src));
    let mut found = Vec::new();
    let check_module = |root: &str, module: &str, found: &mut Vec<String>| {
        let allowed = adapter && ADAPTER_MODULES.contains(&module);
        if DENIED_MODULES.contains(&module) && !allowed {
            found.push(format!("{root}::{module}"));
        }
    };
    for (i, t) in toks.iter().enumerate() {
        let is_root = matches!(t.as_str(), "std" | "core" | "alloc");
        let followed = toks.get(i + 1).map(String::as_str);
        if is_root && followed == Some("::") {
            match toks.get(i + 2).map(String::as_str) {
                // `std::{fs as _, net as _}`: the first segment of every item at the top level of the braces.
                Some("{") => {
                    let mut depth = 0;
                    let mut at_item_start = false;
                    for tok in &toks[i + 2..] {
                        match tok.as_str() {
                            "{" => {
                                depth += 1;
                                at_item_start = depth == 1;
                            }
                            "}" => {
                                depth -= 1;
                                if depth == 0 {
                                    break;
                                }
                            }
                            "," => at_item_start = depth == 1,
                            name => {
                                if at_item_start {
                                    if name == "self" {
                                        found.push("std::{self}".to_string());
                                    }
                                    check_module(t, name, &mut found);
                                }
                                at_item_start = false;
                            }
                        }
                    }
                }
                Some(module) => check_module(t, module, &mut found),
                None => {}
            }
        } else if is_root && t == "std" {
            // `use std as s;` or `use std::{self as s}` would hide every later path from this scan.
            found.push("std used without a path".to_string());
        }
        if t == "extern" && followed == Some("crate") {
            found.push("extern crate".to_string());
        }
        if DENIED_WORDS.contains(&t.as_str()) || (!adapter && FILE_WORDS.contains(&t.as_str())) {
            found.push(t.clone());
        }
    }
    found.sort();
    found.dedup();
    found
}

fn is_clean(src: &str, adapter: bool) -> bool {
    io_violations(src, adapter).is_empty()
}

#[test]
fn io_scanner_catches_what_a_substring_grep_missed() {
    // Each of these evaded the earlier substring check (or was not on its list).
    for bad in [
        "use std::{fs as _, net as _};",
        "use std::{\n    io::{self, Read},\n    collections::HashMap,\n};",
        "use ::std::process::Command;",
        "fn f() { let _ = std :: env :: args(); }",
        "use std::path::Path;",
        "use std::time::Duration;",
        "use core::time::Duration;",
        "fn f() { let _ = File::open(\"x\"); }",
        "use std as s;",
        "use std::{self as s};",
        "extern crate std;",
        "unsafe fn f() {}",
        "fn f() { let _ = Instant::now(); }",
        "use std::fs::{read, write};",
        // Raw string and comment just before the code do not hide it.
        "const A: &str = r#\"x\"#; use std::net::TcpStream;",
        "/* a */ use std::{collections::BTreeMap, thread};",
    ] {
        assert!(!io_violations(bad, false).is_empty(), "missed: {bad}");
    }
    // The adapter may name fs, io, path, os and File, and nothing else.
    let adapter = "use std::fs::{File, OpenOptions};\nuse std::io;\nuse std::path::Path;\nuse std::os::unix::fs::FileExt;";
    assert!(is_clean(adapter, true));
    assert!(!is_clean(adapter, false));
    assert!(!is_clean("use std::{fs, net};", true));
    assert!(!is_clean("use std::env;", true));
    // Words in comments, doc comments, string literals and lifetimes are not code.
    let fine = "//! uses std::fs and unsafe\n/// std::net\n/* std::process /* nested */ unsafe */\n\
                fn f<'a>(x: &'a str) -> &'a str { let _ = \"std::env unsafe\"; let _ = '\\''; let _ = 'x'; \
                let _ = r#\"std::fs \" unsafe\"#; x }\nuse core::fmt;\nuse core::error::Error;";
    assert_eq!(io_violations(fine, false), Vec::<String>::new());
}

#[test]
fn core_has_no_io_and_no_unsafe() {
    // The one exception: `src/file.rs`, the opt-in `FileSource` adapter (`part.file`), may name `std::fs`, `std::io`,
    // `std::path` and `std::os` and use `File`. Everything else on the list is refused there too.
    let adapter = std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/src/file.rs"));
    let mut seen_adapter = false;
    let mut seen = 0;
    let mut stack = vec![std::path::PathBuf::from(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/src"
    ))];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|e| e == "rs") {
                seen += 1;
                let text = std::fs::read_to_string(&path).unwrap();
                let is_adapter = path == adapter;
                seen_adapter |= is_adapter;
                let found = io_violations(&text, is_adapter);
                assert!(found.is_empty(), "{}: {found:?}", path.display());
                // No other module builds on the adapter, and the adapter only reads.
                let code = strip_comments_and_literals(&text);
                if is_adapter {
                    for word in ["write(", "create(", "append(", "truncate("] {
                        assert!(!code.contains(word), "{} contains `{word}`", path.display());
                    }
                } else {
                    for word in ["crate::file", "FileSource::", "file::FileSource"] {
                        assert!(!code.contains(word), "{} contains `{word}`", path.display());
                    }
                }
            }
        }
    }
    assert!(seen >= 5, "found only {seen} source files");
    // The adapter is compiled only when asked for.
    assert!(seen_adapter, "src/file.rs not found");
    let lib = include_str!("../src/lib.rs").replace('\r', "");
    assert!(
        lib.contains("#[cfg(all(feature = \"std\", any(windows, unix)))]\npub mod file;\n"),
        "`mod file` must stay behind the `std` feature"
    );
    let manifest = include_str!("../Cargo.toml").replace('\r', "");
    assert!(
        manifest.contains("\ndefault = []\n"),
        "no feature is on by default"
    );
}

#[test]
#[ignore = "vhdx.consumer: not built; see ROADMAP.md"]
fn vhdkit_adapter_reads_a_vhdx_as_bytes() {}
