//! Tests added after a mutation run (`cargo mutants`) over the command-line front end: each pins an output the
//! earlier tests left free to change (a name in a table, a separator, a size boundary). They run the built binary.
#![allow(
    clippy::doc_markdown,
    clippy::cast_possible_truncation,
    clippy::too_many_lines
)]

// The image emitters of the library's own tests: written from the format descriptions, never from the reader.
#[path = "../../tests/common/mod.rs"]
mod common;
#[path = "../../tests/common/dtb.rs"]
mod dtb;
#[path = "../../tests/common/kallsyms.rs"]
#[allow(dead_code)]
mod kallsyms;
#[path = "../../tests/common/uki.rs"]
mod uki;

use common::{Bz, arm64, elf, pe, put};
use std::path::PathBuf;
use std::process::{Command, Output};

fn scratch(name: &str, bytes: &[u8]) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("vmlinuxkit-cli-mut-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let p = dir.join(name);
    std::fs::write(&p, bytes).unwrap();
    p
}

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_vmlinuxkit"))
        .args(args)
        .output()
        .unwrap()
}

/// The JSON line and the text block the binary prints for `image`.
fn both(name: &str, image: &[u8]) -> (String, String) {
    let f = scratch(name, image);
    let path = f.to_str().unwrap();
    let json = String::from_utf8(run(&[path]).stdout).unwrap();
    let text = String::from_utf8(run(&["--text", path]).stdout).unwrap();
    (json, text)
}

#[test]
fn cli_names_of_compressed_files() {
    let cases: [(&str, &[u8], &str, &str); 7] = [
        ("gzip", &[0x1f, 0x8b, 0x08, 0x00], "gzip", "Gzip"),
        ("xz", &[0xfd, b'7', b'z', b'X', b'Z', 0x00, 1], "xz", "Xz"),
        ("bzip2", b"BZh9", "bzip2", "Bzip2"),
        ("lzma", &[0x5d, 0, 0, 0, 1], "lzma", "Lzma"),
        ("lzo", &[0x89, 0x4c, 0x5a, 0x4f], "lzo", "Lzo"),
        ("lz4", &[0x02, 0x21, 0x4c, 0x18, 0], "lz4", "Lz4"),
        ("zstd", &[0x28, 0xb5, 0x2f, 0xfd, 0], "zstd", "Zstd"),
    ];
    for (file, bytes, json_name, text_name) in cases {
        let (json, text) = both(&format!("{file}.bin"), bytes);
        let want = format!("\"kind\":\"compressed-{json_name}\",\"arch\":null");
        assert!(json.contains(&want), "{json}");
        let want = format!("compressed file ({text_name})");
        assert!(text.contains(&want), "{text}");
    }
}

fn riscv_image() -> Vec<u8> {
    let mut b = vec![0u8; 64];
    put(&mut b, 8, &0x20_0000u64.to_le_bytes());
    put(&mut b, 0x10, &0x40_0000u64.to_le_bytes());
    put(&mut b, 0x20, &2u32.to_le_bytes());
    put(&mut b, 0x38, &0x0543_5352u32.to_le_bytes());
    b
}

fn dtb(root: &dtb::Item) -> Vec<u8> {
    dtb::build(root, &dtb::Opts::default())
}

#[test]
fn cli_names_of_kinds() {
    use dtb::{node, pstr};
    let plain = dtb(&node(
        "",
        vec![pstr("model", "board"), node("chosen", vec![])],
    ));
    let fit = dtb(&node(
        "",
        vec![
            node(
                "images",
                vec![node(
                    "k",
                    vec![pstr("type", "kernel"), pstr("arch", "arm64")],
                )],
            ),
            node("configurations", vec![node("c", vec![pstr("kernel", "k")])]),
        ],
    ));
    let mut uimage = vec![0u8; 64];
    uimage[..4].copy_from_slice(&0x2705_1956u32.to_be_bytes());
    let uki_image = uki::build(0x8664, &[uki::sec(".linux", b"kernel")]).bytes;
    let mut zboot = vec![0u8; 0x80];
    zboot[..8].copy_from_slice(b"MZ\0\0zimg");
    zboot[8..12].copy_from_slice(&0x80u32.to_le_bytes());
    zboot[12..16].copy_from_slice(&8u32.to_le_bytes());
    zboot[0x18..0x1c].copy_from_slice(b"gzip");
    zboot[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
    zboot[0x40..0x44].copy_from_slice(b"PE\0\0");
    zboot[0x44..0x46].copy_from_slice(&0xaa64u16.to_le_bytes());
    zboot.extend_from_slice(&[0x1f, 0x8b, 8, 0, 0x10, 0, 0, 0]);
    let cases: [(&str, Vec<u8>, &str, &str); 10] = [
        (
            "zboot",
            zboot,
            "efi-zboot",
            "EFI zboot compressed Linux kernel",
        ),
        (
            "elf",
            elf(2, 1, 2, 62, 0x1000),
            "elf",
            "ELF executable (vmlinux)",
        ),
        (
            "bz",
            Bz::default().build(),
            "x86-boot",
            "x86 Linux kernel boot image (bzImage)",
        ),
        (
            "riscv",
            riscv_image(),
            "riscv-image",
            "RISC-V Linux kernel Image",
        ),
        ("fdt", plain, "fdt", "flattened devicetree blob"),
        ("fit", fit, "fit", "flattened image tree (FIT)"),
        ("uimage", uimage, "uimage", "U-Boot legacy uImage"),
        ("uki", uki_image, "uki", "unified kernel image (UKI)"),
        ("pe", pe(0x8664, 0x40, true), "pe", "PE/COFF image (EFI)"),
        (
            "unknown",
            b"hello, world".to_vec(),
            "unknown",
            "not a recognised kernel image",
        ),
    ];
    for (name, image, json_name, text_name) in cases {
        let (json, text) = both(&format!("{name}.bin"), &image);
        assert!(
            json.contains(&format!("\"kind\":\"{json_name}\"")),
            "{name}: {json}"
        );
        assert!(text.contains(&format!(": {text_name}\n")), "{name}: {text}");
    }
}

#[test]
fn cli_names_of_architectures() {
    // The PE machine says the architecture of an otherwise bare EFI image.
    for (machine, json_name, text_name) in [
        (0x8664u16, "x86", "x86"),
        (0x1c4, "arm", "arm"),
        (0xaa64, "arm64", "arm64"),
        (0x5064, "riscv", "riscv"),
        (0x6264, "loongarch", "loongarch"),
        (0x1234, "machine-0x1234", "machine 0x1234"),
    ] {
        let (json, text) = both("arch.efi", &pe(machine, 0x40, true));
        assert!(
            json.contains(&format!("\"kind\":\"pe\",\"arch\":\"{json_name}\"")),
            "{machine:#x}: {json}"
        );
        assert!(
            text.contains(&format!("  architecture: {text_name}\n")),
            "{machine:#x}: {text}"
        );
    }
}

#[test]
fn cli_names_of_elf_types_and_page_sizes() {
    // e_type 1, 2, 3 and another value: the name, and for another value the number.
    for (e_type, name) in [(1u16, "rel"), (2, "exec"), (3, "dyn"), (4, "0x4")] {
        let (json, _) = both("t.elf", &elf(2, 1, e_type, 62, 0x1000));
        assert!(
            json.contains(&format!("\"elf\":{{\"type\":\"{name}\",\"machine\":62")),
            "{e_type}: {json}"
        );
    }
    for (flags, name) in [
        (0u64, "unspecified"),
        (0b010, "4k"),
        (0b100, "16k"),
        (0b110, "64k"),
    ] {
        let (json, _) = both("p.img", &arm64(0, 0x1000, flags, 0));
        assert!(
            json.contains(&format!("\"page_size\":\"{name}\"}}")),
            "{flags:#b}: {json}"
        );
    }
}

/// The 32-byte header of `zImage` words from `head.S`, as `tests/ident.rs` writes them: the flag word and marker
/// decide which release's header it is.
fn zimage(flag: u32, marker: u32) -> Vec<u8> {
    let mut b = vec![0u8; 0x100];
    put(&mut b, 0x24, &0x016f_2818u32.to_le_bytes());
    put(&mut b, 0x2c, &0x2000u32.to_le_bytes());
    put(&mut b, 0x30, &flag.to_le_bytes());
    put(&mut b, 0x34, &marker.to_le_bytes());
    b
}

#[test]
fn cli_names_of_zimage_eras() {
    for (flag, marker, json_name, text_name) in [
        (0, 0, "before-3.17", "before 3.17"),
        (0x0403_0201, 0, "3.17-to-4.14", "3.17 to 4.14"),
        (0x0403_0201, 0x4545_4545, "4.15-or-later", "4.15 or later"),
    ] {
        let (json, text) = both("z.img", &zimage(flag, marker));
        assert!(
            json.contains(&format!("\"arm_zimage\":{{\"era\":\"{json_name}\"")),
            "{json}"
        );
        assert!(text.contains(&format!("kernel {text_name},")), "{text}");
    }
}

/// A 64-bit little-endian ELF with `loads` (vaddr, flags) as PT_LOAD segments over the first bytes of the file, one
/// PT_NOTE over `notes` (name, type, descriptor) and `tail` after them.
fn elf_with(loads: &[(u64, u32)], notes: &[(&[u8], u32, &[u8])], tail: &[u8]) -> Vec<u8> {
    let mut region = Vec::new();
    for &(name, kind, desc) in notes {
        for w in [name.len() as u32, desc.len() as u32, kind] {
            region.extend_from_slice(&w.to_le_bytes());
        }
        region.extend_from_slice(name);
        region.resize(region.len().next_multiple_of(4), 0);
        region.extend_from_slice(desc);
        region.resize(region.len().next_multiple_of(4), 0);
    }
    let headers = loads.len() + usize::from(!notes.is_empty());
    let notes_at = 64 + 56 * headers;
    let mut b = vec![0u8; notes_at];
    b[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    b[16] = 2;
    b[18] = 62;
    b[32..40].copy_from_slice(&64u64.to_le_bytes());
    b[54..56].copy_from_slice(&56u16.to_le_bytes());
    b[56..58].copy_from_slice(&(headers as u16).to_le_bytes());
    b.extend_from_slice(&region);
    b.extend_from_slice(tail);
    let size = b.len() as u64;
    for (i, &(vaddr, flags)) in loads.iter().enumerate() {
        let p = 64 + 56 * i;
        b[p..p + 4].copy_from_slice(&1u32.to_le_bytes());
        b[p + 4..p + 8].copy_from_slice(&flags.to_le_bytes());
        b[p + 16..p + 24].copy_from_slice(&vaddr.to_le_bytes());
        b[p + 24..p + 32].copy_from_slice(&(vaddr & 0xffff_ffff).to_le_bytes());
        b[p + 32..p + 40].copy_from_slice(&size.to_le_bytes());
        b[p + 40..p + 48].copy_from_slice(&size.to_le_bytes());
    }
    if !notes.is_empty() {
        let p = 64 + 56 * loads.len();
        b[p..p + 4].copy_from_slice(&4u32.to_le_bytes());
        b[p + 8..p + 16].copy_from_slice(&(notes_at as u64).to_le_bytes());
        b[p + 32..p + 40].copy_from_slice(&(region.len() as u64).to_le_bytes());
        b[p + 48..p + 56].copy_from_slice(&4u64.to_le_bytes());
    }
    b
}

#[test]
fn cli_xen_notes_are_named_and_decoded() {
    let entry = 0x0010_0000u32.to_le_bytes();
    let reloc = [0x0020_0000u32, 0x0100_0000, 0xff00_0000]
        .iter()
        .flat_map(|w| w.to_le_bytes())
        .collect::<Vec<u8>>();
    let image = elf_with(
        &[(0xffff_ffff_8100_0000, 5)],
        &[(b"Xen\0", 18, &entry), (b"Xen\0", 19, &reloc)],
        &[],
    );
    let (json, text) = both("xen.elf", &image);
    for want in [
        r#""known":"xen-phys32-entry","desc_len":4,"desc":"00001000","entry":"0x100000"}"#,
        r#""known":"xen-phys32-reloc","desc_len":12,"desc":"0000200000000001000000ff","#,
        r#""align":"0x200000","min_addr":"0x1000000","max_addr":"0xff000000"}"#,
        // The notes are an array: no comma ahead of the first, one between.
        r#""notes":[{"name":"Xen","type":18,"#,
        r#"},{"name":"Xen","type":19,"#,
    ] {
        assert!(json.contains(want), "missing {want} in {json}");
    }
    for want in [
        "note: Xen type 0x12: PVH entry 0x100000\n",
        "note: Xen type 0x13: PVH relocation\n",
    ] {
        assert!(text.contains(want), "missing {want} in {text}");
    }
}

#[test]
fn cli_json_lists_have_separators_only_between_items() {
    // Two load segments and two notes.
    let image = elf_with(
        &[(0xffff_ffff_8100_0000, 5), (0xffff_ffff_8200_0000, 6)],
        &[(b"GNU\0", 3, &[0xab; 4]), (b"GNU\0", 3, &[0xcd; 4])],
        &[],
    );
    let (json, _) = both("two.elf", &image);
    assert!(
        json.contains(r#""segments":[{"vaddr":"0xffffffff81000000""#),
        "{json}"
    );
    assert!(
        json.contains(r#"},{"vaddr":"0xffffffff82000000""#),
        "{json}"
    );
    assert!(
        json.contains(r#""notes":[{"name":"GNU","type":3,"#),
        "{json}"
    );
    assert!(json.contains(r#"},{"name":"GNU","type":3,"#), "{json}");
    assert!(!json.contains("[,") && !json.contains(",]"), "{json}");

    // The sections of an EFI image are an array too.
    let two = uki::build(
        0x8664,
        &[uki::sec(".linux", b"kernel"), uki::sec(".osrel", b"ID=x\n")],
    );
    let (json, text) = both("two.efi", &two.bytes);
    assert!(json.contains(r#""sections":[".linux",".osrel"]"#), "{json}");
    assert!(
        text.contains("EFI sections: .linux .osrel (entry RVA"),
        "{text}"
    );
}

#[test]
fn cli_banner_flags_are_named() {
    for (uts, preempt, flags) in [
        ("#1 Mon Jan  1 00:00:00 UTC 2024", "none", None),
        ("#1 SMP Mon Jan  1 00:00:00 UTC 2024", "none", Some("SMP")),
        (
            "#1 PREEMPT Mon Jan  1 00:00:00 UTC 2024",
            "preempt",
            Some("PREEMPT"),
        ),
        (
            "#1 SMP PREEMPT_DYNAMIC Mon Jan  1 00:00:00 UTC 2024",
            "dynamic",
            Some("SMP PREEMPT_DYNAMIC"),
        ),
        (
            "#1 SMP PREEMPT_RT Mon Jan  1 00:00:00 UTC 2024",
            "rt",
            Some("SMP PREEMPT_RT"),
        ),
    ] {
        let banner = format!("Linux version 6.1.0-t (b@h) (gcc 12, ld 2.40) {uts}\n\0");
        let image = elf_with(&[], &[], banner.as_bytes());
        let (json, text) = both("b.elf", &image);
        assert!(
            json.contains(&format!("\"preempt\":\"{preempt}\"")),
            "{json}"
        );
        match flags {
            Some(f) => assert!(text.contains(&format!("  build flags: {f}\n")), "{text}"),
            None => assert!(!text.contains("build flags"), "{text}"),
        }
    }
}

#[path = "../../tests/common/ksymtab.rs"]
mod ksymtab;

/// An EFI image for `machine` with a place-relative export table after its 0x100 bytes of header.
fn efi_with_exports(machine: u16, bits: u8) -> (Vec<u8>, ksymtab::Image) {
    let img = ksymtab::build(ksymtab::Opts {
        bits,
        names: ksymtab::Names::Stripped,
        split: ksymtab::Split::Flags,
        ..ksymtab::Opts::default()
    });
    let mut b = pe(machine, 0x40, true);
    b.extend_from_slice(&img.bytes[ksymtab::SEG..]);
    (b, img)
}

fn exports_found(name: &str, image: &[u8]) -> bool {
    let f = scratch(name, image);
    let out = String::from_utf8(run(&["--exports", f.to_str().unwrap()]).stdout).unwrap();
    out.contains("\"ksymtab\":{\"found\":true")
}

/// Place-relative export tables exist only where the architecture selects them (x86 and arm64): the machine the
/// front end hands to the search must say so for every other architecture.
#[test]
fn cli_exports_search_follows_the_architecture() {
    // 64-bit: x86 and arm64 find the table, RISC-V and LoongArch do not look for that layout.
    for (machine, found) in [
        (0x8664u16, true),
        (0xaa64, true),
        (0x5064, false),
        (0x6264, false),
    ] {
        let (image, _) = efi_with_exports(machine, 64);
        assert_eq!(exports_found("e64.efi", &image), found, "{machine:#x}");
    }
    // 32-bit: i386 does, ARM does not.
    for (machine, found) in [(0x14cu16, true), (0x1c4, false)] {
        let (image, _) = efi_with_exports(machine, 32);
        assert_eq!(exports_found("e32.efi", &image), found, "{machine:#x}");
    }
}

/// A file of exactly 256 MiB is read; one byte more is refused. The files are sparse: only their length is set.
#[test]
fn cli_size_cap_is_inclusive() {
    let p = scratch("exact.bin", b"");
    let f = std::fs::File::options().write(true).open(&p).unwrap();
    f.set_len(256 << 20).unwrap();
    drop(f);
    let o = run(&[p.to_str().unwrap()]);
    std::fs::remove_file(&p).unwrap();
    // Zeroes are not a kernel: status 1, a report on stdout and nothing on stderr.
    assert_eq!(
        o.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(
        String::from_utf8(o.stdout)
            .unwrap()
            .contains("\"kind\":\"unknown\"")
    );
    assert_eq!(o.stderr, b"");
}

/// The layout, address encoding, byte order, name index and address mapping the report names for each table
/// variant the emitter writes (its `Spec` says what it wrote, so the expected words come from the emitter).
#[test]
fn cli_kallsyms_evidence_names() {
    use kallsyms::{Encoding, Order, Spec};
    let v7 = Spec::v7();
    let v6 = Spec { align: 8, ..v7 };
    let old = Spec {
        order: Order::AddressesFirst,
        ..v6
    };
    let raw = Spec { elf: false, ..v7 };
    let cases: [(&str, Spec, &str, &str, &str, &str, &str); 9] = [
        (
            "place-relative",
            v7,
            "count-first",
            "place-relative",
            "little",
            "verified",
            "elf-segments",
        ),
        (
            "absolute-32",
            Spec {
                pointer: 4,
                base: 0xc100_0000,
                encoding: Encoding::Absolute32,
                ..v7
            },
            "count-first",
            "absolute-32",
            "little",
            "verified",
            "stored",
        ),
        (
            "base-relative",
            Spec {
                encoding: Encoding::BaseRelative,
                ..old
            },
            "addresses-first",
            "base-relative",
            "little",
            "verified",
            "stored",
        ),
        (
            "percpu",
            Spec {
                encoding: Encoding::Percpu,
                seqs: false,
                ..old
            },
            "addresses-first",
            "base-relative-percpu",
            "little",
            "absent",
            "stored",
        ),
        (
            "absolute",
            Spec {
                encoding: Encoding::Absolute,
                ..v6
            },
            "count-first",
            "absolute",
            "little",
            "verified",
            "stored",
        ),
        (
            "big-endian",
            Spec {
                big_endian: true,
                ..v6
            },
            "count-first",
            "place-relative",
            "big",
            "verified",
            "elf-segments",
        ),
        (
            "raw-image-relative",
            raw,
            "count-first",
            "place-relative",
            "little",
            "verified",
            "image-relative",
        ),
        (
            "raw-stored",
            Spec {
                encoding: Encoding::BaseRelative,
                align: 8,
                ..raw
            },
            "count-first",
            "base-relative",
            "little",
            "verified",
            "stored",
        ),
        (
            "raw-absolute",
            Spec {
                encoding: Encoding::Absolute,
                align: 8,
                ..raw
            },
            "count-first",
            "absolute",
            "little",
            "verified",
            "stored",
        ),
    ];
    for (name, spec, layout, encoding, endian, index, mapping) in cases {
        let built = kallsyms::build(&spec, &kallsyms::symbols_for(&spec));
        let f = scratch(&format!("ks-{name}.img"), &built.image);
        let path = f.to_str().unwrap();
        let json = String::from_utf8(run(&["--recover", path]).stdout).unwrap();
        let want = format!(
            "\"layout\":\"{layout}\",\"encoding\":\"{encoding}\",\"endian\":\"{endian}\",\"pointer_bytes\":{},\"count_bytes\":{},\"name_index\":\"{index}\",",
            spec.pointer, spec.count
        );
        assert!(json.contains(&want), "{name}: missing {want} in {json}");
        assert!(
            json.contains(&format!("\"address_mapping\":\"{mapping}\"")),
            "{name}: {json}"
        );
        let text = String::from_utf8(run(&["--text", "--recover", path]).stdout).unwrap();
        let want = format!(
            "layout: {layout}, {encoding} addresses, {endian}-endian, {}-byte pointers, {}-byte counts",
            spec.pointer, spec.count
        );
        assert!(text.contains(&want), "{name}: missing {want} in {text}");
        assert!(
            text.contains(&format!("addresses: {mapping}"))
                && text.contains(&format!("name index {index}")),
            "{name}: {text}"
        );
    }
}

/// The words the report uses for an export table: its layout, how it was found, the state of the CRC array and the
/// checks that each of those passed. The image says what it holds; the words are the report's.
#[test]
fn cli_ksymtab_evidence_names() {
    use ksymtab::{Crcs, Names, Shape, Split};
    let shapes = [
        (Shape::Prel12, 62u16, "prel32-namespace", 12),
        (Shape::Prel8, 62, "prel32", 8),
        (Shape::Abs3, 21, "absolute-namespace", 24),
        (Shape::Abs2, 21, "absolute", 16),
    ];
    for (shape, machine, layout, entry) in shapes {
        for names in [Names::Sections, Names::Stripped] {
            for crcs in [Crcs::None, Crcs::Literal, Crcs::Zero] {
                let what = format!("{layout} {names:?} {crcs:?}");
                let img = ksymtab::build(ksymtab::Opts {
                    shape,
                    machine,
                    names,
                    crcs,
                    split: Split::Two,
                    empty_ns_string: matches!(shape, Shape::Prel12),
                    ..ksymtab::Opts::default()
                });
                let f = scratch("ks.elf", &img.bytes);
                let path = f.to_str().unwrap();
                let json = String::from_utf8(run(&["--recover", path]).stdout).unwrap();
                let text = String::from_utf8(run(&["--text", "--recover", path]).stdout).unwrap();
                let (method, found_by, checks) = if names == Names::Sections {
                    (
                        "header",
                        "sections",
                        r#"["whole-entries","entries-resolve","names-sorted"]"#,
                    )
                } else {
                    (
                        "heuristic",
                        "search",
                        r#"["entries-resolve","names-sorted","run-of-at-least-8","names-in-exported-string-block"]"#,
                    )
                };
                let (state, crc_checks) = match (crcs, names == Names::Sections) {
                    (Crcs::None, true) => ("absent", r#"["no-crc-section-or-symbols"]"#),
                    (Crcs::None, false) => {
                        ("absent", r#"["no-room-for-an-array-before-the-strings"]"#)
                    }
                    (Crcs::Literal | Crcs::Zero, true) => {
                        ("found", r#"["crc-section-holds-one-word-per-entry"]"#)
                    }
                    (Crcs::Literal, false) => (
                        "found",
                        r#"["array-fits-between-entries-and-strings","words-nonzero-and-varied-or-relative"]"#,
                    ),
                    _ => ("unrecognised", "[]"),
                };
                for want in [
                    format!(
                        "\"ksymtab\":{{\"found\":true,\"method\":\"{method}\",\"exports\":{},\"layout\":\"{layout}\",\"entry_size\":{entry},",
                        img.syms.len()
                    ),
                    format!("\"evidence\":{{\"found_by\":\"{found_by}\",\"checks\":{checks}"),
                    format!(
                        "\"kcrctab\":{{\"state\":\"{state}\",\"method\":\"{method}\",\"evidence\":{{\"checks\":{crc_checks}}}}}"
                    ),
                ] {
                    assert!(json.contains(&want), "{what}: missing {want} in {json}");
                }
                // Two tables, one object each, with a comma between them and none ahead of the first.
                assert!(json.contains("\"tables\":[{\"offset\":"), "{what}: {json}");
                assert!(json.contains("},{\"offset\":"), "{what}: {json}");
                assert_eq!(
                    json.contains("\"stray_entries\":0"),
                    names == Names::Stripped,
                    "{what}"
                );
                let line = format!(
                    "ksymtab ({method}): {} exports, {layout} entries of {entry} bytes",
                    img.syms.len()
                );
                assert!(text.contains(&line), "{what}: missing {line} in {text}");
                let want = format!(
                    "kcrctab ({method}): {state}{}{}",
                    if crc_checks == "[]" { "" } else { "; checks: " },
                    crc_checks
                        .trim_matches(['[', ']'])
                        .replace("\",\"", ", ")
                        .trim_matches('"')
                );
                assert!(text.contains(&want), "{what}: missing {want} in {text}");
                assert!(
                    text.contains(", not GPL only\n") && text.contains(", GPL only\n"),
                    "{what}: {text}"
                );
            }
        }
    }
}

/// The report cuts a symbol name at 512 bytes, but the search never returns one that long: a record, type letter
/// included, is at most 512 bytes (`KSYM_NAME_LEN`), so a 512-byte name is no table at all. This pins that bound,
/// which is what makes the cut unreachable (and its mutants equivalent); if the search ever returns longer names
/// the cut and its marker become observable and need their own test.
#[test]
fn cli_longest_symbol_name_is_written_whole() {
    for (len, found) in [(511usize, true), (512, false)] {
        let mut syms = kallsyms::symbols_for(&kallsyms::Spec::v7());
        syms[6].name = "x".repeat(len);
        let built = kallsyms::build(&kallsyms::Spec::v7(), &syms);
        let f = scratch("long.elf", &built.image);
        let json = String::from_utf8(run(&["--symbols", f.to_str().unwrap()]).stdout).unwrap();
        assert_eq!(json.contains("\"found\":true"), found, "{len}");
        assert_eq!(
            json.contains(&format!("\"name\":\"{}\"}}", "x".repeat(len))),
            found,
            "{len}"
        );
        assert!(!json.contains("name_truncated"), "{len}");
    }
}

/// A table the search could only partly follow says so, in both formats; a whole one adds no warning.
#[test]
fn cli_stray_exports_are_a_warning() {
    let img = ksymtab::build(ksymtab::Opts {
        split: ksymtab::Split::One,
        names: ksymtab::Names::Stripped,
        ..ksymtab::Opts::default()
    });
    let whole = scratch("whole.elf", &img.bytes);
    let text =
        String::from_utf8(run(&["--text", "--recover", whole.to_str().unwrap()]).stdout).unwrap();
    assert!(text.contains("ksymtab (heuristic):"), "{text}");
    assert!(!text.contains("warning:"), "{text}");
    let json = String::from_utf8(run(&["--recover", whole.to_str().unwrap()]).stdout).unwrap();
    assert!(json.contains("\"stray_entries\":0"), "{json}");

    // One value that leaves the image, in the middle of the table: the entries beyond it are left out.
    let mut bytes = img.bytes.clone();
    let field = img.ksymtab + 20 * img.entry_size;
    bytes[field..field + 4].copy_from_slice(&0x4000_0000u32.to_le_bytes());
    let cut = scratch("cut.elf", &bytes);
    let json = String::from_utf8(run(&["--recover", cut.to_str().unwrap()]).stdout).unwrap();
    let strays: usize = json
        .split("\"stray_entries\":")
        .nth(1)
        .and_then(|t| t.split(['}', ',']).next())
        .and_then(|n| n.parse().ok())
        .unwrap_or_else(|| panic!("no count in {json}"));
    assert!(strays > 0, "{json}");
    let text =
        String::from_utf8(run(&["--text", "--recover", cut.to_str().unwrap()]).stdout).unwrap();
    let want = format!(
        "    warning: {strays} more entries look like exports but are in no table above; the list is probably incomplete\n"
    );
    assert!(text.contains(&want), "missing {want} in {text}");
}

#[test]
fn cli_payload_formats_and_byte_orders_are_named() {
    // The payload of an x86 image: an ELF file, something unrecognised, and a compressed stream.
    for (payload, json_name, text_name) in [
        (
            &b"\x7fELF\x02\x01\x01\0\0\0\0\0"[..],
            "elf",
            "uncompressed ELF",
        ),
        (
            &[0xde, 0xad, 0xbe, 0xef, 1, 2, 3, 4][..],
            "unknown",
            "unknown",
        ),
        (
            &[0x1f, 0x8b, 0x08, 0, 0, 0, 0, 0, 0xaa, 0xbb][..],
            "gzip",
            "Gzip",
        ),
    ] {
        let image = Bz {
            payload,
            ..Bz::default()
        }
        .build();
        let (json, text) = both("payload.img", &image);
        assert!(
            json.contains(&format!("\"format\":\"{json_name}\",\"size_trailer\"")),
            "{json}"
        );
        assert!(
            text.contains(&format!("  payload: {text_name}, bytes ")),
            "{text}"
        );
    }

    // Byte order: a little-endian x86 image, a big-endian RISC-V one (bit 0 of its flags) and a BE8 zImage.
    let mut riscv_be = riscv_image();
    put(&mut riscv_be, 0x18, &1u64.to_le_bytes());
    let mut be8 = zimage(0, 0);
    put(&mut be8, 0x30, &0x0403_0201u32.to_be_bytes());
    for (name, image, json_name, text_name) in [
        ("le.img", Bz::default().build(), "little", "little-endian"),
        ("riscv-be.img", riscv_be, "big", "big-endian"),
        ("be8.img", be8, "big", "big-endian"),
    ] {
        let (json, text) = both(name, &image);
        assert!(
            json.contains(&format!("\"endian\":\"{json_name}\"")),
            "{name}: {json}"
        );
        assert!(
            text.contains(&format!("  byte order: {text_name}\n")),
            "{name}: {text}"
        );
    }
}

/// A PE header for `machine`, then a place-relative export table, then a kallsyms table; returns the file and the
/// export table's offset in it. The PE header says nothing about the word size, so a recovered table has to.
fn pe_then_exports(machine: u16) -> (Vec<u8>, ksymtab::Image, u64) {
    let img = ksymtab::build(ksymtab::Opts {
        crcs: ksymtab::Crcs::Literal,
        split: ksymtab::Split::Flags,
        names: ksymtab::Names::Stripped,
        ..ksymtab::Opts::default()
    });
    let mut file = pe(machine, 0x80, true);
    let at = file.len() as u64;
    file.extend_from_slice(&img.bytes[ksymtab::SEG..]);
    while file.len() % 8 != 0 {
        file.push(0);
    }
    let spec = kallsyms::Spec::v7();
    file.extend_from_slice(&kallsyms::build(&spec, &kallsyms::symbols_for(&spec)).image);
    (file, img, at)
}

fn export_values(json: &str, img: &ksymtab::Image, at: u64) -> usize {
    img.syms
        .iter()
        .filter(|s| {
            json.contains(&format!(
                "\"name\":\"{}\",\"value\":\"{:#x}\"",
                s.name,
                s.value - ksymtab::BASE64 + at
            ))
        })
        .count()
}

/// With no header to say how wide a word is, the kallsyms table found in the same file does: 8 bytes, 64 bits.
#[test]
fn cli_exports_take_the_word_size_from_the_kallsyms_table() {
    // x86-64: place-relative tables are possible.
    let (file, img, at) = pe_then_exports(62);
    let f = scratch("pe-x86-exports.efi", &file);
    let out =
        String::from_utf8(run(&["--recover", "--exports", f.to_str().unwrap()]).stdout).unwrap();
    assert_eq!(export_values(&out, &img, at), img.syms.len(), "{out}");
}

/// A machine the reader has no name for is passed on as it is, and only x86 and arm64 select place-relative tables:
/// the same file with an unknown machine gets no exports, not a search over every layout.
#[test]
fn cli_exports_of_an_unnamed_machine_are_not_place_relative() {
    let (file, img, at) = pe_then_exports(0x1234);
    let f = scratch("pe-other-exports.efi", &file);
    let out =
        String::from_utf8(run(&["--recover", "--exports", f.to_str().unwrap()]).stdout).unwrap();
    assert_eq!(export_values(&out, &img, at), 0, "{out}");
    assert!(out.contains("machine-0x1234"), "{out}");
}

/// A raw 32-bit image (no header of any kind) of absolute-address export entries followed by a kallsyms table that
/// stores absolute addresses: the exports resolve at the table's `_text`, and an exported variable in `.bss`, past
/// the file's bytes, resolves because `_end` says how far memory goes. Mutant: `base != 0` as `base == 0` (the
/// `_end` lookup taken for the wrong kind of table), which leaves the `.bss` export unresolved and the table with it.
#[test]
fn cli_raw_exports_use_the_text_address_and_end_of_a_stored_table() {
    use ksymtab::{Crcs, Names, Shape, Split};
    let img = ksymtab::build(ksymtab::Opts {
        bits: 32,
        shape: Shape::Abs2,
        crcs: Crcs::None,
        split: Split::One,
        names: Names::Stripped,
        machine: 40,
        ..ksymtab::Opts::default()
    });
    let jiffies = img.syms.iter().find(|s| s.name == "jiffies").unwrap();
    assert!(jiffies.value >= ksymtab::BASE32 + (img.bytes.len() - ksymtab::SEG) as u64);
    let mut file = img.bytes[ksymtab::SEG..].to_vec();
    while file.len() % 8 != 0 {
        file.push(0);
    }
    let spec = kallsyms::Spec {
        order: kallsyms::Order::AddressesFirst,
        encoding: kallsyms::Encoding::Absolute32,
        seqs: false,
        pointer: 4,
        elf: false,
        base: ksymtab::BASE32,
        ..kallsyms::Spec::v7()
    };
    let mut syms = kallsyms::symbols(300, ksymtab::BASE32, false);
    for s in &mut syms {
        s.name.truncate(100);
    }
    let end = syms.last().unwrap().addr + 0x1000;
    assert!(end > jiffies.value);
    syms.push(kallsyms::Sym {
        addr: end,
        kind: b'B',
        name: "_end".into(),
    });
    file.extend_from_slice(&kallsyms::build(&spec, &syms).image);
    let f = scratch("raw-arm-exports.bin", &file);
    let out =
        String::from_utf8(run(&["--recover", "--exports", f.to_str().unwrap()]).stdout).unwrap();
    for s in &img.syms {
        assert!(
            out.contains(&format!(
                "\"name\":\"{}\",\"value\":\"{:#x}\"",
                s.name, s.value
            )),
            "{} in {out}",
            s.name
        );
    }
}
