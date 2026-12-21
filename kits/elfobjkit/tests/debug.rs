//! Tests for the `debug.*` rows of `ROADMAP.md` (section bytes handed to `dwarfkit`). Images are hand-built from
//! `docs/sources.md` E2, E9, E14, E16 and E17 with the offsets written out in `tests/common/mod.rs`; none is from a real
//! file except in `real.rs`.

#[allow(dead_code)]
mod common;

use common::{DATA, Sh, Spec, all_specs};
use elfobjkit::shdr::{SHF_ALLOC, SHF_COMPRESSED, SHF_TLS, SHT_NOBITS, SHT_PROGBITS, SHT_STRTAB};
use elfobjkit::{Data, Elf, Error};
use std::fs;
use std::path::Path;

/// A section the test wants: name, type, flags and contents.
struct Want {
    name: &'static str,
    sh_type: u32,
    flags: u64,
    body: Vec<u8>,
}

fn want(name: &'static str, body: &[u8]) -> Want {
    Want {
        name,
        sh_type: SHT_PROGBITS,
        flags: 0,
        body: body.to_vec(),
    }
}

/// Section 0 is null, 1 is `.shstrtab`, then `wants` in order. Names and bodies are laid out from `DATA` on.
fn image(spec: &Spec, wants: &[Want]) -> Vec<u8> {
    let mut names = vec![0u8];
    let mut name_at = Vec::new();
    for w in wants {
        name_at.push(u32::try_from(names.len()).unwrap());
        names.extend_from_slice(w.name.as_bytes());
        names.push(0);
    }
    let shstrtab_name = u32::try_from(names.len()).unwrap();
    names.extend_from_slice(b".shstrtab\0");
    let mut shs = vec![
        Sh::default(),
        Sh {
            name: shstrtab_name,
            sh_type: SHT_STRTAB,
            offset: DATA as u64,
            size: names.len() as u64,
            ..Sh::default()
        },
    ];
    let mut at = DATA + names.len();
    let mut placed = Vec::new();
    for (w, &n) in wants.iter().zip(&name_at) {
        shs.push(Sh {
            name: n,
            sh_type: w.sh_type,
            flags: w.flags,
            offset: at as u64,
            size: w.body.len() as u64,
            ..Sh::default()
        });
        placed.push(at);
        at += w.body.len();
    }
    let mut s = spec.clone();
    s.shstrndx = 1;
    let mut v = s.build(&[], &shs, at + 8);
    v[DATA..DATA + names.len()].copy_from_slice(&names);
    for (w, &p) in wants.iter().zip(&placed) {
        if w.sh_type != SHT_NOBITS {
            v[p..p + w.body.len()].copy_from_slice(&w.body);
        }
    }
    v
}

#[test]
fn debug_sections_are_plain_sections() {
    for spec in all_specs() {
        let info: &[u8] = &[0x01, 0x02, 0x03, 0x04, 0x05, 0xff, 0x00, 0x7f];
        // Bytes that start like a zlib stream; the crate must not look at them.
        let z: &[u8] = b"ZLIB\x00\x00\x00\x00\x00\x00\x00\x09abc";
        let wants = [
            want(".text", b"code"),
            want(".debug_info", info),
            want(".zdebug_info", z),
            want(".debug_abbrev", b""),
            Want {
                name: ".debug_nobits",
                sh_type: SHT_NOBITS,
                flags: 0,
                body: vec![0; 5],
            },
        ];
        let img = image(&spec, &wants);
        let elf = Elf::parse(&img).unwrap();
        let expect = if spec.data == 1 { Data::Lsb } else { Data::Msb };

        let d = elf.section_by_name(b".debug_info").unwrap().unwrap();
        assert_eq!(d.index, 3);
        assert_eq!(d.bytes, info);
        assert_eq!(d.name, b".debug_info");
        assert_eq!(d.byte_order, expect);
        assert!(!d.compressed);
        assert_eq!(d.header.size, info.len() as u64);

        // `.zdebug_*` is a section like any other: found by its own name, bytes untouched.
        let zd = elf.section_by_name(b".zdebug_info").unwrap().unwrap();
        assert_eq!(zd.index, 4);
        assert_eq!(zd.bytes, z);
        assert_eq!(zd.byte_order, expect);
        assert!(!zd.compressed);

        // Any section, not only debug ones.
        assert_eq!(
            elf.section_by_name(b".text").unwrap().unwrap().bytes,
            b"code"
        );
        let st = elf.section_by_name(b".shstrtab").unwrap().unwrap();
        assert_eq!(st.index, 1);
        assert_eq!(st.header.sh_type, SHT_STRTAB);

        // Empty and NOBITS sections have no bytes.
        assert_eq!(
            elf.section_by_name(b".debug_abbrev")
                .unwrap()
                .unwrap()
                .bytes,
            b""
        );
        let nb = elf.section_by_name(b".debug_nobits").unwrap().unwrap();
        assert_eq!(nb.bytes, b"");
        assert_eq!(nb.header.size, 5);

        // The name matches exactly: no prefix, no suffix, no case folding, no alias between `.debug_` and `.zdebug_`.
        for miss in [
            &b".debug_inf"[..],
            b".debug_info2",
            b".Debug_info",
            b"debug_info",
            b".debug",
            b".zdebug_abbrev",
            b".debug_line",
            b"",
        ] {
            assert_eq!(
                elf.section_by_name(miss).unwrap(),
                None,
                "{}",
                String::from_utf8_lossy(miss)
            );
        }
    }
}

#[test]
fn first_of_several_sections_with_one_name_is_returned() {
    let spec = Spec::elf64();
    let img = image(
        &spec,
        &[want(".debug_str", b"first"), want(".debug_str", b"second")],
    );
    let elf = Elf::parse(&img).unwrap();
    let s = elf.section_by_name(b".debug_str").unwrap().unwrap();
    assert_eq!((s.index, s.bytes), (2, &b"first"[..]));
    // The listing shows both, in table order, with names.
    let names: Vec<_> = elf
        .section_entries()
        .unwrap()
        .map(|e| (e.index, e.name.unwrap().map(<[u8]>::to_vec)))
        .collect();
    assert_eq!(names.len(), 4);
    assert_eq!(names[0], (0, Some(Vec::new())));
    assert_eq!(names[2].1.as_deref(), Some(&b".debug_str"[..]));
    assert_eq!(names[3].1.as_deref(), Some(&b".debug_str"[..]));
}

#[test]
fn compressed_flag_is_visible_on_debug_sections() {
    for spec in all_specs() {
        // E14: a Chdr then the compressed bytes; 12 bytes in ELF32, 24 in ELF64 (derived, E2). The section bytes are
        // handed out whole, header included.
        let mut body = Vec::new();
        let mut chdr = vec![0u8; if spec.is32() { 12 } else { 24 }];
        spec.put(&mut chdr, 0, 1, 4); // ch_type ELFCOMPRESS_ZLIB
        if spec.is32() {
            spec.put(&mut chdr, 4, 0x1234, 4);
            spec.put(&mut chdr, 8, 8, 4);
        } else {
            spec.put(&mut chdr, 8, 0x1234, 8);
            spec.put(&mut chdr, 16, 8, 8);
        }
        body.extend_from_slice(&chdr);
        body.extend_from_slice(b"packed");
        let wants = [
            Want {
                name: ".debug_info",
                sh_type: SHT_PROGBITS,
                flags: SHF_COMPRESSED,
                body: body.clone(),
            },
            Want {
                name: ".debug_line",
                sh_type: SHT_PROGBITS,
                flags: 0,
                body: b"plain".to_vec(),
            },
            // Other flag bits do not mean compressed.
            Want {
                name: ".debug_str",
                sh_type: SHT_PROGBITS,
                flags: SHF_ALLOC | SHF_TLS | 0x1000,
                body: b"other".to_vec(),
            },
            // The flag is kept next to other bits.
            Want {
                name: ".debug_ranges",
                sh_type: SHT_PROGBITS,
                flags: SHF_COMPRESSED | 0x20,
                body: chdr.clone(),
            },
        ];
        let img = image(&spec, &wants);
        let elf = Elf::parse(&img).unwrap();

        let c = elf.section_by_name(b".debug_info").unwrap().unwrap();
        assert!(c.compressed);
        assert_eq!(c.bytes, &body[..], "header and payload, not decompressed");
        assert_eq!(c.header.flags & SHF_COMPRESSED, SHF_COMPRESSED);
        // It agrees with the M2 parse of the compression header.
        let ch = elf.compression(&c.header).unwrap().unwrap();
        assert_eq!(ch.ch_type, 1);
        assert_eq!(ch.size, 0x1234);
        assert_eq!(ch.data, b"packed");

        let p = elf.section_by_name(b".debug_line").unwrap().unwrap();
        assert!(!p.compressed);
        assert_eq!(p.bytes, b"plain");
        let o = elf.section_by_name(b".debug_str").unwrap().unwrap();
        assert!(!o.compressed);
        assert_eq!(o.bytes, b"other");
        assert!(
            elf.section_by_name(b".debug_ranges")
                .unwrap()
                .unwrap()
                .compressed
        );
    }
}

#[test]
fn lookup_errors_are_reported() {
    let spec = Spec::elf64();
    // A matched section whose bytes leave the buffer is an error, not a silent miss.
    let mut img = image(&spec, &[want(".debug_info", b"abcd"), want(".x", b"y")]);
    let sh_at = spec.header_len() + 2 * usize::from(spec.shentsize);
    spec.put(&mut img, sh_at + 32, 0x10_0000, 8); // sh_size of section 2
    let elf = Elf::parse(&img).unwrap();
    assert!(matches!(
        elf.section_by_name(b".debug_info"),
        Err(Error::OutOfBounds { .. })
    ));
    // Other sections are still found.
    assert_eq!(elf.section_by_name(b".x").unwrap().unwrap().bytes, b"y");

    // A section whose own name cannot be read does not hide a match elsewhere, but a name that is not found is then
    // reported as an error, since the missing section might be the unreadable one.
    let mut img = image(&spec, &[want(".debug_info", b"abcd"), want(".x", b"y")]);
    let sh_at = spec.header_len() + 3 * usize::from(spec.shentsize);
    spec.put(&mut img, sh_at, 0x00ff_0000, 4); // sh_name of section 3 beyond the table
    let elf = Elf::parse(&img).unwrap();
    assert_eq!(
        elf.section_by_name(b".debug_info").unwrap().unwrap().bytes,
        b"abcd"
    );
    assert!(matches!(
        elf.section_by_name(b".debug_line"),
        Err(Error::BadStringIndex { .. })
    ));
    // The same when the unreadable name comes before the match.
    let mut img = image(&spec, &[want(".x", b"y"), want(".debug_info", b"abcd")]);
    let sh_at = spec.header_len() + 2 * usize::from(spec.shentsize);
    spec.put(&mut img, sh_at, 0x00ff_0000, 4); // sh_name of section 2
    let elf = Elf::parse(&img).unwrap();
    let found = elf.section_by_name(b".debug_info").unwrap().unwrap();
    assert_eq!((found.index, found.bytes), (3, &b"abcd"[..]));

    // No name table at all: nothing can be found by name.
    let mut s = spec.clone();
    s.shstrndx = 0;
    let shs = [
        Sh::default(),
        Sh {
            sh_type: SHT_PROGBITS,
            offset: DATA as u64,
            size: 4,
            ..Sh::default()
        },
    ];
    let img = s.build(&[], &shs, DATA + 8);
    let elf = Elf::parse(&img).unwrap();
    assert_eq!(elf.section_by_name(b".debug_info"), Ok(None));
    // A file with no section headers at all.
    let img = spec.image(DATA);
    assert_eq!(
        Elf::parse(&img).unwrap().section_by_name(b".debug_info"),
        Ok(None)
    );
}

// ---- debug.no-dwarf ----

/// What decoding DWARF needs and a section-bytes crate must not contain: variable-length integers, abbreviation
/// tables, line programs and the `DW_*` constants. Matched case-insensitively.
const DWARF_TOKENS: &[&str] = &[
    "leb128",
    "uleb",
    "sleb",
    "abbrev",
    "dw_tag",
    "dw_at_",
    "dw_form",
    "dw_lns",
    "dw_lne",
    "dw_op_",
    "dw_ut_",
    "dw_children",
    "line_program",
    "lineprogram",
    "line program",
    "line_number_program",
    "dwarf_version",
    "compilation unit",
    "compile_unit",
    "debug_info_entry",
    "unit_header",
];

fn dwarf_token_in(text: &str) -> Option<&'static str> {
    let lower = text.to_ascii_lowercase();
    DWARF_TOKENS.iter().copied().find(|t| lower.contains(t))
}

#[test]
fn crate_has_no_dwarf_decoding() {
    // The matcher catches what it should.
    assert_eq!(dwarf_token_in("fn read_uleb128(b: &[u8])"), Some("leb128"));
    assert_eq!(
        dwarf_token_in("const DW_TAG_member: u16 = 0x0d;"),
        Some("dw_tag")
    );
    assert_eq!(dwarf_token_in("struct AbbrevTable"), Some("abbrev"));
    assert_eq!(
        dwarf_token_in("fn run_line_program()"),
        Some("line_program")
    );
    assert_eq!(dwarf_token_in("/// Section bytes by name"), None);

    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut n = 0;
    for e in fs::read_dir(&root).unwrap() {
        let p = e.unwrap().path();
        if p.extension().is_none_or(|x| x != "rs") {
            continue;
        }
        n += 1;
        let file = p
            .file_name()
            .unwrap()
            .to_string_lossy()
            .to_ascii_lowercase();
        assert!(
            !file.contains("dwarf") && !file.contains("leb") && !file.contains("line"),
            "module {file} looks like DWARF decoding"
        );
        let text = fs::read_to_string(&p).unwrap();
        if let Some(tok) = dwarf_token_in(&text) {
            panic!("{} contains `{tok}`", p.display());
        }
    }
    assert!(n >= 8, "found only {n} source files");
    // The crate is dependency-free, so no DWARF crate is pulled in either.
    let manifest =
        fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml")).unwrap();
    assert!(!manifest.contains("[dependencies]"));
}
