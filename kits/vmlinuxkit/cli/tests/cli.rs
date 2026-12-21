//! Runs the built `vmlinuxkit` binary. Rows not built yet are `#[ignore]` stubs and are never deleted.
#![allow(clippy::doc_markdown, clippy::cast_possible_truncation)]

// The emitters of the library's own tests: written from the format descriptions, never from the reader.
#[path = "../../tests/common/kallsyms.rs"]
#[allow(dead_code)]
mod kallsyms;
#[path = "../../tests/common/ksymtab.rs"]
#[allow(clippy::too_many_lines)]
mod ksymtab;

use std::path::PathBuf;
use std::process::{Command, Output};

fn scratch(name: &str, bytes: &[u8]) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("vmlinuxkit-cli-test-{}", std::process::id()));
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

fn arm64() -> Vec<u8> {
    let mut b = vec![0u8; 64];
    b[0x10..0x18].copy_from_slice(&0x1000u64.to_le_bytes());
    b[0x38..0x3c].copy_from_slice(b"ARM\x64");
    b
}

#[test]
fn cli_identify_json() {
    let f = scratch("a.img", &arm64());
    let o = run(&[f.to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(0));
    let out = String::from_utf8(o.stdout).unwrap();
    assert!(out.starts_with("{\"file\":"), "{out}");
    assert!(out.contains("\"kind\":\"arm64-image\""), "{out}");
    assert!(
        out.contains("\"arch\":\"arm64\",\"bits\":64,\"endian\":\"little\""),
        "{out}"
    );
    assert_eq!(out.lines().count(), 1);

    // Absent facts are null, not missing keys: a protocol 2.00 setup header has none of these fields, and an
    // EFI stub whose section table is cut off has no sections.
    let mut b = vec![0u8; 0x800];
    b[..2].copy_from_slice(b"MZ");
    b[0x3c] = 0x40;
    b[0x40..0x44].copy_from_slice(b"PE\0\0");
    b[0x44..0x46].copy_from_slice(&0x8664u16.to_le_bytes());
    b[0x46..0x48].copy_from_slice(&0xffffu16.to_le_bytes()); // NumberOfSections past the limit
    b[0x1fe..0x200].copy_from_slice(&0xaa55u16.to_le_bytes());
    b[0x202..0x206].copy_from_slice(b"HdrS");
    b[0x206..0x208].copy_from_slice(&0x0200u16.to_le_bytes());
    let f = scratch("old.img", &b);
    let out = String::from_utf8(run(&[f.to_str().unwrap()]).stdout).unwrap();
    for want in [
        "\"relocatable\":null",
        "\"version\":null,\"pref_address\":null,\"kernel_64\":null,\"efi_handover_64\":null",
        "\"entry_rva\":null,\"sections\":null}",
    ] {
        assert!(out.contains(want), "missing {want} in {out}");
    }
}

#[test]
fn cli_arm_zimage() {
    let mut b = vec![0u8; 0x100];
    b[0x24..0x28].copy_from_slice(&0x016f_2818u32.to_le_bytes());
    b[0x2c..0x30].copy_from_slice(&0x100u32.to_le_bytes());
    b[0x30..0x34].copy_from_slice(&0x0403_0201u32.to_le_bytes());
    // A devicetree appended at the end word: magic and a 40-byte size.
    b.extend_from_slice(&0xd00d_feedu32.to_be_bytes());
    b.extend_from_slice(&40u32.to_be_bytes());
    b.resize(0x128, 0);
    let f = scratch("z.img", &b);
    let o = run(&[f.to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(0));
    let out = String::from_utf8(o.stdout).unwrap();
    assert!(
        out.contains("\"kind\":\"arm-zimage\",\"arch\":\"arm\",\"bits\":32"),
        "{out}"
    );
    assert!(
        out.contains("\"arm_zimage\":{\"era\":\"3.17-to-4.14\",\"be8\":false,\"start\":\"0x0\",\"end\":\"0x100\",\"table_offset\":null,\"appended_dtb\":{\"offset\":256,\"length\":40}}"),
        "{out}"
    );
    let o = run(&["--text", f.to_str().unwrap()]);
    let out = String::from_utf8(o.stdout).unwrap();
    assert!(
        out.contains("ARM Linux kernel boot image (zImage)"),
        "{out}"
    );
    assert!(out.contains("kernel 3.17 to 4.14, 0x0 to 0x100"), "{out}");
    assert!(
        out.contains("appended devicetree: at 0x100, 40 bytes"),
        "{out}"
    );
}

#[test]
fn cli_zboot() {
    let mut b = vec![0u8; 0x80];
    b[..8].copy_from_slice(b"MZ\0\0zimg");
    b[8..12].copy_from_slice(&0x80u32.to_le_bytes());
    b[12..16].copy_from_slice(&8u32.to_le_bytes());
    b[0x18..0x1c].copy_from_slice(b"gzip");
    b[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
    b[0x40..0x44].copy_from_slice(b"PE\0\0");
    b[0x44..0x46].copy_from_slice(&0xaa64u16.to_le_bytes());
    b.extend_from_slice(&[0x1f, 0x8b, 8, 0, 0x10, 0, 0, 0]);
    let f = scratch("zb.efi", &b);
    let o = run(&[f.to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(0));
    let out = String::from_utf8(o.stdout).unwrap();
    assert!(
        out.contains("\"kind\":\"efi-zboot\",\"arch\":\"arm64\""),
        "{out}"
    );
    assert!(
        out.contains("\"zboot\":{\"compression\":\"gzip\",\"payload_offset\":128,\"payload_size\":8,\"uncompressed_size\":16}"),
        "{out}"
    );
    let o = run(&["--text", f.to_str().unwrap()]);
    let out = String::from_utf8(o.stdout).unwrap();
    assert!(out.contains("zboot: gzip kernel, 8 bytes at 0x80"), "{out}");
}

#[test]
fn cli_text() {
    let f = scratch("b.img", &arm64());
    let o = run(&["--text", f.to_str().unwrap()]);
    let out = String::from_utf8(o.stdout).unwrap();
    assert!(out.contains("arm64 Linux kernel Image"), "{out}");
    assert!(out.contains("architecture: arm64"), "{out}");
    assert!(out.contains("image size: 4096"), "{out}");
}

#[test]
fn cli_args() {
    let o = run(&["--help"]);
    assert_eq!(o.status.code(), Some(0));
    assert!(
        String::from_utf8(o.stdout)
            .unwrap()
            .contains("usage: vmlinuxkit")
    );
    let o = run(&["--version"]);
    assert!(
        String::from_utf8(o.stdout)
            .unwrap()
            .starts_with("vmlinuxkit 0.")
    );
    let o = run(&[]);
    assert_eq!(o.status.code(), Some(2));
    let o = run(&["--bogus", "x"]);
    assert_eq!(o.status.code(), Some(2));
    assert!(
        String::from_utf8(o.stderr)
            .unwrap()
            .contains("unknown option --bogus")
    );
}

#[test]
fn cli_exit_codes() {
    let good = scratch("c.img", &arm64());
    let junk = scratch("d.bin", b"not a kernel");
    assert_eq!(run(&[good.to_str().unwrap()]).status.code(), Some(0));
    assert_eq!(
        run(&[good.to_str().unwrap(), junk.to_str().unwrap()])
            .status
            .code(),
        Some(1)
    );
    let missing = good.with_file_name("does-not-exist");
    let o = run(&[good.to_str().unwrap(), missing.to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(2));
    // The readable file is still reported when another fails.
    assert!(String::from_utf8(o.stdout).unwrap().contains("arm64-image"));
}

/// Files over 256 MiB are refused. The file is sparse: only its length is set.
fn cli_hostile_size_cap() {
    let p = scratch("big.bin", b"");
    let f = std::fs::File::options().write(true).open(&p).unwrap();
    f.set_len((256 << 20) + 1).unwrap();
    drop(f);
    let o = run(&[p.to_str().unwrap()]);
    std::fs::remove_file(&p).unwrap();
    assert_eq!(o.status.code(), Some(2));
    assert_eq!(o.stdout, [] as [u8; 0]);
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(err.contains("larger than 256 MiB"), "{err}");
}

#[test]
fn cli_hostile() {
    cli_hostile_size_cap();
    let dir = scratch("e.bin", b"").parent().unwrap().to_path_buf();
    let empty = dir.join("e.bin");
    let o = run(&[empty.to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(1));
    assert!(
        String::from_utf8(o.stdout)
            .unwrap()
            .contains("\"kind\":\"unknown\"")
    );
    // A directory is an error, not a panic.
    let o = run(&[dir.to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(2));
    // A file whose name looks like an option is reachable after `--`.
    let o = run(&["--", empty.to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(1));
    // Every truncation of a valid header, and a run of 0xff, is handled without a crash (status 0, 1 or 2 only).
    let full = arm64();
    for n in [0usize, 1, 7, 0x37, 0x38, 0x3b, 0x3f] {
        let f = scratch("t.bin", &full[..n]);
        assert!(
            matches!(run(&[f.to_str().unwrap()]).status.code(), Some(0 | 1)),
            "len {n}"
        );
    }
    let f = scratch("ff.bin", &[0xff; 4096]);
    assert!(matches!(
        run(&[f.to_str().unwrap()]).status.code(),
        Some(0 | 1)
    ));
}

/// The `--recover` JSON of an image, and the exit status.
fn recover(name: &str, image: &[u8], extra: &[&str]) -> (String, Option<i32>) {
    let f = scratch(name, image);
    let mut args = vec!["--recover"];
    args.extend_from_slice(extra);
    args.push(f.to_str().unwrap());
    let o = run(&args);
    (String::from_utf8(o.stdout).unwrap(), o.status.code())
}

/// A `kallsyms` image of the v7.0 layout (an ELF file) holding `syms`.
fn kallsyms_image(syms: &[kallsyms::Sym]) -> Vec<u8> {
    kallsyms::build(&kallsyms::Spec::v7(), syms).image
}

fn kallsyms_syms() -> Vec<kallsyms::Sym> {
    kallsyms::symbols_for(&kallsyms::Spec::v7())
}

fn exports_image(
    names: ksymtab::Names,
    split: ksymtab::Split,
    crcs: ksymtab::Crcs,
) -> ksymtab::Image {
    ksymtab::build(ksymtab::Opts {
        crcs,
        split,
        names,
        ..ksymtab::Opts::default()
    })
}

/// The elements of the `"list"` of exports, as the emitter's symbols say they must be.
fn export_list(syms: &[ksymtab::Sym], value: impl Fn(u64) -> u64) -> String {
    let items: Vec<String> = syms
        .iter()
        .map(|s| {
            let ns = s
                .ns
                .as_ref()
                .map_or_else(|| "null".to_string(), |n| format!("\"{n}\""));
            format!(
                "{{\"name\":\"{}\",\"value\":\"{:#x}\",\"namespace\":{ns},\"crc\":\"{:#010x}\",\"gpl_only\":{}}}",
                s.name,
                value(s.value),
                s.crc,
                s.gpl
            )
        })
        .collect();
    format!("\"list\":[{}]", items.join(","))
}

/// An arm64 `Image` header in front of `body`.
fn arm64_with(body: &[u8]) -> Vec<u8> {
    let mut b = arm64();
    b.extend_from_slice(body);
    let memory = b.len() as u64 + ksymtab::BSS;
    b[0x10..0x18].copy_from_slice(&memory.to_le_bytes());
    b
}

/// An image with a banner, the two copies of `init_uts_ns` a kernel links, and an embedded configuration.
fn metadata_image(uts_release: &str) -> Vec<u8> {
    let uts = |version: &str| {
        let mut b = vec![0u8; 6 * 65];
        for (i, f) in ["Linux", "(none)", uts_release, version, "aarch64", "(none)"]
            .iter()
            .enumerate()
        {
            b[65 * i..65 * i + f.len()].copy_from_slice(f.as_bytes());
        }
        b
    };
    let version = "#5 SMP PREEMPT Mon Jan  1 00:00:00 UTC 2024";
    let mut body =
        format!("Linux version 6.1.0-t (b@h) (gcc 12, ld 2.40) {version}\n\0").into_bytes();
    body.extend(uts("# SMP PREEMPT "));
    body.extend(uts(version));
    // A gzip member by shape only (RFC 1952): a header, two bytes, a CRC and the length 7.
    body.extend_from_slice(b"IKCFG_ST");
    body.extend_from_slice(&[
        0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 2, 3, 3, 0, 1, 2, 3, 4, 7, 0, 0, 0,
    ]);
    body.extend_from_slice(b"IKCFG_ED");
    arm64_with(&body)
}

#[test]
#[allow(clippy::too_many_lines)] // one row, several images
fn cli_recovery_report() {
    // Without the option there is no search and no member for one.
    let syms = kallsyms_syms();
    let image = kallsyms_image(&syms);
    let f = scratch("plain.elf", &image);
    let out = String::from_utf8(run(&[f.to_str().unwrap()]).stdout).unwrap();
    assert!(!out.contains("\"recovery\""), "{out}");

    // The summary has the count and the base, and no symbol, whatever the table holds.
    let (out, code) = recover("sum.elf", &image, &[]);
    assert_eq!(code, Some(0));
    assert_eq!(out.lines().count(), 1);
    assert!(out.ends_with("}}\n"), "{out}");
    let want = format!(
        "\"recovery\":{{\"kallsyms\":{{\"found\":true,\"method\":\"heuristic\",\"symbols\":{},\"text_address\":\"0xffffffff81000000\"",
        syms.len()
    );
    assert!(out.contains(&want), "{out}");
    assert!(out.len() < 4000 && !out.contains("\"list\""), "{out}");
    assert!(!out.contains("some_data_19"), "{out}");

    // Every symbol, in table order, only on request.
    let (out, _) = recover("all.elf", &image, &["--symbols"]);
    let items: Vec<String> = syms
        .iter()
        .map(|s| {
            format!(
                "{{\"address\":\"{:#x}\",\"type\":\"{}\",\"name\":\"{}\"}}",
                s.addr,
                char::from(s.kind),
                s.name
            )
        })
        .collect();
    assert!(
        out.contains(&format!("\"list\":[{}]}},\"ksymtab\"", items.join(","))),
        "{out}"
    );
    let f = scratch("all2.elf", &image);
    let out = String::from_utf8(run(&["--text", "--symbols", f.to_str().unwrap()]).stdout).unwrap();
    let lines: Vec<&str> = out
        .lines()
        .filter(|l| l.starts_with("    ffffffff"))
        .collect();
    assert_eq!(lines.len(), syms.len());
    for (line, s) in lines.iter().zip(&syms) {
        assert_eq!(
            *line,
            format!("    {:016x} {} {}", s.addr, char::from(s.kind), s.name)
        );
    }

    // Exports by section name: the tables, and every export with its CRC, namespace and licence flag.
    let img = exports_image(
        ksymtab::Names::Sections,
        ksymtab::Split::Two,
        ksymtab::Crcs::Literal,
    );
    let (out, _) = recover("x.elf", &img.bytes, &[]);
    let want = format!(
        "\"exports\":{},\"layout\":\"prel32-namespace\",\"entry_size\":12",
        img.syms.len()
    );
    assert!(out.contains(&want), "{out}");
    assert!(
        out.contains(&format!("\"count\":{},\"gpl_only\":false", img.first)),
        "{out}"
    );
    assert!(
        out.contains(&format!(
            "\"count\":{},\"gpl_only\":true",
            img.syms.len() - img.first
        )),
        "{out}"
    );
    assert!(!out.contains("\"list\""), "{out}");
    let (out, _) = recover("x2.elf", &img.bytes, &["--exports"]);
    assert!(out.contains(&export_list(&img.syms, |v| v)), "{out}");
    let f = scratch("x3.elf", &img.bytes);
    let out = String::from_utf8(run(&["--text", "--exports", f.to_str().unwrap()]).stdout).unwrap();
    for s in &img.syms {
        let ns = s.ns.as_ref().map_or(String::new(), |n| format!(" [{n}]"));
        let gpl = if s.gpl { " gpl" } else { "" };
        let want = format!(
            "    {:#x} {}{ns} crc {:#010x}{gpl}\n",
            s.value, s.name, s.crc
        );
        assert!(out.contains(&want), "missing {want} in {out}");
    }

    // A raw image: no section headers, place-relative entries, values relative to the start of the file, and
    // one export in the memory past the file that only the header's image size covers.
    let img = exports_image(
        ksymtab::Names::Stripped,
        ksymtab::Split::Flags,
        ksymtab::Crcs::Literal,
    );
    let raw = arm64_with(&img.bytes[ksymtab::SEG..]);
    let (out, _) = recover("raw.img", &raw, &["--exports"]);
    assert!(
        out.contains(&export_list(&img.syms, |v| v - ksymtab::BASE64 + 64)),
        "{out}"
    );

    // A compressed kernel says why nothing was found.
    let mut bz = vec![0u8; 0x2000];
    bz[0x1f1] = 4;
    bz[0x1fe..0x200].copy_from_slice(&0xaa55u16.to_le_bytes());
    bz[0x202..0x206].copy_from_slice(b"HdrS");
    bz[0x206..0x208].copy_from_slice(&0x020fu16.to_le_bytes());
    let (out, code) = recover("bz.img", &bz, &[]);
    assert_eq!(code, Some(0));
    assert!(
        out.contains("\"kallsyms\":{\"found\":false,\"method\":\"heuristic\",\"reason\":\"no kallsyms token table was found\",\"note\":\"the kernel in this file is compressed\"}"),
        "{out}"
    );

    // Noise: nothing is found, and nothing is invented.
    let (out, code) = recover("noise.bin", b"not a kernel", &["--symbols", "--exports"]);
    assert_eq!(code, Some(1));
    assert!(
        out.contains("\"kallsyms\":{\"found\":false,\"method\":\"heuristic\",\"reason\":\"no kallsyms token table was found\"},\"ksymtab\":{\"found\":false,\"reason\":\"not searched: the image does not say its word size and byte order\"},\"uts\":null"),
        "{out}"
    );
    assert!(out.contains("\"version_agreement\":null}"), "{out}");
    assert!(!out.contains("\"list\""), "{out}");

    // The uts name, the configuration's range and the version agreement.
    let image = metadata_image("6.1.0-t");
    let (out, _) = recover("meta.img", &image, &[]);
    let start = image.windows(8).position(|w| w == b"IKCFG_ST").unwrap() + 8;
    for want in [
        "\"release\":\"6.1.0-t\",\"version\":\"#5 SMP PREEMPT Mon Jan  1 00:00:00 UTC 2024\",\"machine\":\"aarch64\"".to_string(),
        "\"copies\":2,\"build_number\":true".to_string(),
        format!("\"ikconfig\":{{\"found\":true,\"method\":\"heuristic\",\"offset\":{start},\"length\":20,\"text_size\":7"),
        "\"version_agreement\":{\"banner_uts\":\"agree\"}".to_string(),
        "\"banner\":{\"method\":\"heuristic\"".to_string(),
    ] {
        assert!(out.contains(&want), "missing {want} in {out}");
    }
    let (out, _) = recover("meta2.img", &metadata_image("6.1.1-t"), &[]);
    assert!(out.contains("\"banner_uts\":\"disagree\""), "{out}");
    let f = scratch("meta3.img", &image);
    let out = String::from_utf8(run(&["--text", "--recover", f.to_str().unwrap()]).stdout).unwrap();
    for want in [
        "uts (heuristic): Linux 6.1.0-t #5 SMP PREEMPT Mon Jan  1 00:00:00 UTC 2024 aarch64 (2 copies)",
        &format!("ikconfig (heuristic): gzip at {start:#x}, 20 bytes, 7 inflated"),
        "version agreement: banner_uts agree",
        "kallsyms: not found (searched)",
    ] {
        assert!(out.contains(want), "missing {want} in {out}");
    }
}

/// Names come from the image. The search accepts only printable ASCII in a token table, so what is left to escape
/// is the quote and the backslash. The longest name a kernel table can hold (`KSYM_NAME_LEN` less the type
/// letter) is written whole.
#[test]
fn cli_recovery_hostile_names() {
    let mut syms = kallsyms_syms();
    syms[5].name = "a\"b\\c".to_string();
    syms[6].name = "x".repeat(511);
    let f = scratch("names.elf", &kallsyms_image(&syms));
    let path = f.to_str().unwrap();
    let text = String::from_utf8(run(&["--text", "--symbols", path]).stdout).unwrap();
    assert!(text.contains(r#" a"b\\c"#), "{text}");
    assert!(text.contains(&format!(" {}\n", "x".repeat(511))), "{text}");
    let json = String::from_utf8(run(&["--symbols", path]).stdout).unwrap();
    assert!(json.contains(r#""name":"a\"b\\c""#), "{json}");
    assert!(
        json.contains(&format!("\"name\":\"{}\"}}", "x".repeat(511))),
        "{json}"
    );
}

/// Truncated and damaged images end with a status, never a crash.
#[test]
fn cli_recovery_damaged() {
    let syms = kallsyms_syms();
    let exports = exports_image(
        ksymtab::Names::Sections,
        ksymtab::Split::Two,
        ksymtab::Crcs::Literal,
    );
    for (name, image) in [
        ("k", kallsyms_image(&syms)),
        ("x", exports.bytes),
        ("m", metadata_image("6.1.0-t")),
    ] {
        for i in 1..8 {
            let cut = image.len() * i / 8;
            let mut flipped = image.clone();
            for at in (i * 13..flipped.len()).step_by(211) {
                flipped[at] ^= 0x80 >> (i % 8);
            }
            for (kind, bytes) in [("cut", &image[..cut]), ("flip", &flipped[..])] {
                let (_, code) = recover(
                    &format!("{name}-{kind}-{i}"),
                    bytes,
                    &["--symbols", "--exports"],
                );
                assert!(matches!(code, Some(0 | 1)), "{name} {kind} {i}: {code:?}");
            }
        }
    }
}

#[test]
fn cli_heuristic_flag() {
    // By section name: documented fields, so `header`, with what was checked.
    let img = exports_image(
        ksymtab::Names::Sections,
        ksymtab::Split::Two,
        ksymtab::Crcs::Literal,
    );
    let (out, _) = recover("f1.elf", &img.bytes, &[]);
    for want in [
        "\"ksymtab\":{\"found\":true,\"method\":\"header\"",
        "\"evidence\":{\"found_by\":\"sections\",\"checks\":[\"whole-entries\",\"entries-resolve\",\"names-sorted\"]}",
        "\"kcrctab\":{\"state\":\"found\",\"method\":\"header\",\"evidence\":{\"checks\":[\"crc-section-holds-one-word-per-entry\"]}}",
    ] {
        assert!(out.contains(want), "missing {want} in {out}");
    }

    // The same tables with no section headers: a search, so `heuristic`.
    let img = exports_image(
        ksymtab::Names::Stripped,
        ksymtab::Split::Flags,
        ksymtab::Crcs::Literal,
    );
    let (out, _) = recover("f2.elf", &img.bytes, &[]);
    for want in [
        "\"ksymtab\":{\"found\":true,\"method\":\"heuristic\"",
        "\"evidence\":{\"found_by\":\"search\",\"checks\":[\"entries-resolve\",\"names-sorted\",\"run-of-at-least-8\",\"names-in-exported-string-block\"],\"stray_entries\":0}",
        "\"kcrctab\":{\"state\":\"found\",\"method\":\"heuristic\",\"evidence\":{\"checks\":[\"array-fits-between-entries-and-strings\"",
    ] {
        assert!(out.contains(want), "missing {want} in {out}");
    }
    let img = exports_image(
        ksymtab::Names::Stripped,
        ksymtab::Split::Flags,
        ksymtab::Crcs::None,
    );
    let (out, _) = recover("f3.elf", &img.bytes, &[]);
    assert!(
        out.contains("\"kcrctab\":{\"state\":\"absent\",\"method\":\"heuristic\""),
        "{out}"
    );

    // A damaged value leaves part of the table, and both views say that there is more.
    let mut bytes = img.bytes.clone();
    let at = img.ksymtab + 20 * img.entry_size;
    bytes[at..at + 4].copy_from_slice(&0x4000_0000u32.to_le_bytes());
    let (out, _) = recover("f3b.elf", &bytes, &[]);
    assert!(out.contains("\"exports\":20,"), "{out}");
    assert!(out.contains("\"stray_entries\":20}"), "{out}");
    let f = scratch("f3c.elf", &bytes);
    let out = String::from_utf8(run(&["--text", "--recover", f.to_str().unwrap()]).stdout).unwrap();
    assert!(
        out.contains("warning: 20 more entries look like exports"),
        "{out}"
    );

    // kallsyms is always a search. A name index that does not agree is said, and is not listed as a check.
    let spec = kallsyms::Spec::v7();
    let built = kallsyms::build(&spec, &kallsyms_syms());
    let (out, _) = recover("f4.elf", &built.image, &[]);
    for want in [
        "\"kallsyms\":{\"found\":true,\"method\":\"heuristic\"",
        "\"name_index\":\"verified\"",
        "\"address_mapping\":\"elf-segments\"",
        "\"checks\":[\"token-index-strictly-rising\",\"token-table-matches-index\",\"markers-and-count-agree\",\"addresses-never-decrease\",\"name-index-in-name-order\"]",
        "\"offsets\":{\"num_syms\":",
    ] {
        assert!(out.contains(want), "missing {want} in {out}");
    }
    // Every table that was found says how.
    assert_eq!(
        out.matches("\"found\":true").count(),
        out.matches("\"found\":true,\"method\":").count()
    );
    let mut image = built.image.clone();
    let seqs = built.seqs.expect("a name index");
    image[seqs..seqs + 6].rotate_left(3);
    let (out, _) = recover("f5.elf", &image, &[]);
    assert!(out.contains("\"name_index\":\"mismatch\""), "{out}");
    assert!(!out.contains("name-index-in-name-order"), "{out}");

    // The text view says the same.
    let img = exports_image(
        ksymtab::Names::Sections,
        ksymtab::Split::Two,
        ksymtab::Crcs::Literal,
    );
    let f = scratch("f6.elf", &img.bytes);
    let out = String::from_utf8(run(&["--text", "--recover", f.to_str().unwrap()]).stdout).unwrap();
    for want in [
        "ksymtab (header): ",
        "kcrctab (header): found; checks: crc-section",
    ] {
        assert!(out.contains(want), "missing {want} in {out}");
    }
    let f = scratch("f7.elf", &built.image);
    let out = String::from_utf8(run(&["--text", "--recover", f.to_str().unwrap()]).stdout).unwrap();
    for want in [
        "kallsyms (heuristic): ",
        "checks: token-index-strictly-rising, ",
        "name index verified",
    ] {
        assert!(out.contains(want), "missing {want} in {out}");
    }
}

/// A real `vmlinux` of the build that wrote `System.map`: every listed symbol is a line of the map (the address,
/// type and name), and every listed export has the map's value for its name. Without `CONFIG_KALLSYMS` the map is
/// only used for the exports.
#[test]
#[ignore = "needs a real vmlinux and its map: set VMLINUXKIT_REAL_VMLINUX and VMLINUXKIT_REAL_SYSTEM_MAP"]
fn cli_recovery_real() {
    let image = std::env::var("VMLINUXKIT_REAL_VMLINUX").expect("VMLINUXKIT_REAL_VMLINUX");
    let map = std::env::var("VMLINUXKIT_REAL_SYSTEM_MAP").expect("VMLINUXKIT_REAL_SYSTEM_MAP");
    let map = std::fs::read_to_string(map).unwrap();
    let lines: std::collections::HashSet<&str> = map.lines().collect();
    let o = run(&["--text", "--symbols", "--exports", &image]);
    assert_eq!(o.status.code(), Some(0));
    let out = String::from_utf8(o.stdout).unwrap();
    let (kallsyms, exports) = out.split_once("\n  ksymtab (").expect("an export table");
    let symbols = kallsyms
        .lines()
        .filter(|l| l.strip_prefix("    ").is_some_and(|l| lines.contains(l)))
        .count();
    if let Some((_, rest)) = kallsyms.split_once("  kallsyms (heuristic): ") {
        let count: usize = rest.split(' ').next().unwrap().parse().unwrap();
        assert_eq!(symbols, count, "symbols that are lines of the map");
    }
    let values: std::collections::HashSet<(u64, &str)> = map
        .lines()
        .filter_map(|l| {
            let mut f = l.split_whitespace();
            let a = u64::from_str_radix(f.next()?, 16).ok()?;
            Some((a, f.nth(1)?))
        })
        .collect();
    let mut checked = 0;
    for line in exports.lines().filter(|l| l.starts_with("    0x")) {
        let mut f = line.split_whitespace();
        let value = u64::from_str_radix(&f.next().unwrap()[2..], 16).unwrap();
        let name = f.next().unwrap();
        if name != "entries" {
            assert!(values.contains(&(value, name)), "{line}");
            checked += 1;
        }
    }
    assert!(checked > 0, "no export listed");
    eprintln!("{symbols} symbols and {checked} exports agree with the map");
}

/// A raw kernel image (no ELF header, no boot header: a 32-bit ARM `arch/arm/boot/Image`, or an arm64 `Image`)
/// and the `System.map` of its build: the symbol count and the export count equal the map's. The 32-bit ARM
/// kernel stores absolute addresses, so its exports resolve only against the text address the symbol table
/// gives and a memory size that reaches `.bss` (`_end`).
#[test]
#[ignore = "needs VMLINUXKIT_REAL_RAW_IMAGE and VMLINUXKIT_REAL_RAW_MAP"]
fn cli_recovery_real_raw() {
    let image = std::env::var("VMLINUXKIT_REAL_RAW_IMAGE").expect("VMLINUXKIT_REAL_RAW_IMAGE");
    let map = std::env::var("VMLINUXKIT_REAL_RAW_MAP").expect("VMLINUXKIT_REAL_RAW_MAP");
    let map = std::fs::read_to_string(map).unwrap();
    let exports = map
        .lines()
        .filter_map(|l| l.split_whitespace().nth(2))
        .filter(|n| n.strip_prefix("__ksymtab_").is_some_and(|r| !r.is_empty()))
        .count();
    let symbols = map
        .lines()
        .filter_map(|l| {
            let mut f = l.split_whitespace();
            f.next()?;
            Some(f.next()?.as_bytes()[0])
        })
        .filter(|k| !matches!(k, b'u' | b'n' | b'A' | b'a'))
        .count();
    let o = run(&["--text", "--recover", &image]);
    let out = String::from_utf8(o.stdout).unwrap();
    assert!(
        out.contains(&format!("kallsyms (heuristic): {symbols} symbols")),
        "{out}"
    );
    assert!(
        out.contains(&format!("ksymtab (heuristic): {exports} exports")),
        "{out}"
    );
}

/// A 64-bit little-endian ELF with one PT_LOAD, one PT_NOTE holding a GNU build id and a `Linux` salt note,
/// and a kernel banner in the file body.
fn vmlinux_elf() -> Vec<u8> {
    let banner = b"Linux version 6.1.0-t (b@h) (gcc 12, ld 2.40) #5 SMP PREEMPT_DYNAMIC Mon Jan  1 00:00:00 UTC 2024\n\0";
    let mut notes = Vec::new();
    for (name, kind, desc) in [
        (&b"GNU\0"[..], 3u32, &[0xab_u8; 4][..]),
        (&b"Linux\0"[..], 0x100, &b"salty\0"[..]),
    ] {
        for w in [name.len() as u32, desc.len() as u32, kind] {
            notes.extend_from_slice(&w.to_le_bytes());
        }
        notes.extend_from_slice(name);
        while notes.len() % 4 != 0 {
            notes.push(0);
        }
        notes.extend_from_slice(desc);
        while notes.len() % 4 != 0 {
            notes.push(0);
        }
    }
    let notes_at = 64 + 2 * 56;
    let banner_at = notes_at + notes.len();
    let mut b = vec![0u8; banner_at + banner.len()];
    b[..4].copy_from_slice(b"\x7fELF");
    b[4] = 2;
    b[5] = 1;
    b[16] = 2;
    b[18] = 62;
    b[24..32].copy_from_slice(&0xffff_ffff_8100_0000u64.to_le_bytes());
    b[32..40].copy_from_slice(&64u64.to_le_bytes());
    b[54..56].copy_from_slice(&56u16.to_le_bytes());
    b[56..58].copy_from_slice(&2u16.to_le_bytes());
    // PT_LOAD, R+X, covering the banner.
    let p = 64;
    b[p..p + 4].copy_from_slice(&1u32.to_le_bytes());
    b[p + 4..p + 8].copy_from_slice(&5u32.to_le_bytes());
    b[p + 16..p + 24].copy_from_slice(&0xffff_ffff_8100_0000u64.to_le_bytes());
    b[p + 24..p + 32].copy_from_slice(&0x100_0000u64.to_le_bytes());
    b[p + 32..p + 40].copy_from_slice(&(banner_at as u64).to_le_bytes());
    b[p + 40..p + 48].copy_from_slice(&(banner_at as u64).to_le_bytes());
    // PT_NOTE.
    let p = 64 + 56;
    b[p..p + 4].copy_from_slice(&4u32.to_le_bytes());
    b[p + 8..p + 16].copy_from_slice(&(notes_at as u64).to_le_bytes());
    b[p + 32..p + 40].copy_from_slice(&(notes.len() as u64).to_le_bytes());
    b[p + 48..p + 56].copy_from_slice(&4u64.to_le_bytes());
    b[notes_at..banner_at].copy_from_slice(&notes);
    b[banner_at..].copy_from_slice(banner);
    b
}

#[test]
fn cli_vmlinux_json() {
    let f = scratch("vm.elf", &vmlinux_elf());
    let o = run(&[f.to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(0));
    let out = String::from_utf8(o.stdout).unwrap();
    assert_eq!(out.lines().count(), 1);
    for want in [
        r#""vmlinux":{"link_base":{"vaddr":"0xffffffff81000000","paddr":"0x1000000"}"#,
        r#""flags":5}]"#,
        r#"{"name":"GNU","type":3,"known":"gnu-build-id","desc_len":4,"desc":"abababab","build_id":"abababab"}"#,
        r#"{"name":"Linux","type":256,"known":"linux-build-salt","desc_len":6,"desc":"73616c747900","salt":"salty"}"#,
        r#""banner":{"method":"heuristic","offset":"#,
        r#""release":"6.1.0-t","user":"b","host":"h","compiler":"gcc 12","linker":"ld 2.40","build_number":5,"smp":true,"preempt":"dynamic","complete":true,"timestamp":"Mon Jan  1 00:00:00 UTC 2024"}"#,
        r#""issue":null}"#,
    ] {
        assert!(out.contains(want), "missing {want} in {out}");
    }
}

#[test]
fn cli_vmlinux_text() {
    let f = scratch("vm2.elf", &vmlinux_elf());
    let o = run(&["--text", f.to_str().unwrap()]);
    let out = String::from_utf8(o.stdout).unwrap();
    for want in [
        "link base: virtual 0xffffffff81000000, physical 0x1000000",
        "load segments: 1",
        "note: GNU type 0x3: build id abababab",
        "note: Linux type 0x100: build salt \"salty\"",
        "release: 6.1.0-t",
        "build number: 5",
        "build flags: SMP PREEMPT_DYNAMIC",
    ] {
        assert!(out.contains(want), "missing {want} in {out}");
    }
}

#[test]
fn cli_new_blocks_only_when_present() {
    // The first-slice output of an arm64 image has none of the optional blocks.
    let f = scratch("c.img", &arm64());
    let out = String::from_utf8(run(&[f.to_str().unwrap()]).stdout).unwrap();
    for absent in [
        "\"riscv\"",
        "\"fdt\"",
        "\"uimage\"",
        "\"vmlinux\"",
        "\"banner\"",
    ] {
        assert!(!out.contains(absent), "{absent} in {out}");
    }
    // RISC-V: version word 0x0002_0000 is 2.0 under the header's major/minor split.
    let mut r = vec![0u8; 64];
    r[0x20..0x24].copy_from_slice(&0x0000_0002u32.to_le_bytes());
    r[0x38..0x3c].copy_from_slice(&0x0543_5352u32.to_le_bytes());
    r[0x10..0x18].copy_from_slice(&0x2000u64.to_le_bytes());
    let f = scratch("r.img", &r);
    let out = String::from_utf8(run(&[f.to_str().unwrap()]).stdout).unwrap();
    assert!(out.contains(r#""riscv":{"version":"0.2","#), "{out}");
    assert!(out.contains(r#""image_size":8192"#), "{out}");
    let out = String::from_utf8(run(&["--text", f.to_str().unwrap()]).stdout).unwrap();
    assert!(out.contains("RISC-V header: version 0.2"), "{out}");
}

#[test]
fn cli_x86_blocks() {
    // A minimal protocol 2.15 setup header with the loader byte 0x70 (GRUB, version 0), the 64-bit handover
    // flag and a handover offset. Offsets are from the boot protocol field table.
    let mut b = vec![0u8; 0x2000];
    b[0x1f1] = 4;
    b[0x1fe..0x200].copy_from_slice(&0xaa55u16.to_le_bytes());
    b[0x202..0x206].copy_from_slice(b"HdrS");
    b[0x206..0x208].copy_from_slice(&0x020fu16.to_le_bytes());
    b[0x210] = 0x70;
    b[0x236..0x238].copy_from_slice(&0x0009u16.to_le_bytes()); // kernel_64 and efi_handover_64
    b[0x264..0x268].copy_from_slice(&0x1000u32.to_le_bytes());
    let f = scratch("x.img", &b);
    let out = String::from_utf8(run(&[f.to_str().unwrap()]).stdout).unwrap();
    assert!(
        out.contains(
            r#""loader":{"type_of_loader":112,"undefined":false,"id":7,"name":"GRUB","version":0}"#
        ),
        "{out}"
    );
    assert!(
        out.contains(r#""efi_handover":{"entry_32":null,"entry_64":"0x1200"}"#),
        "{out}"
    );
    assert!(out.contains(r#""kernel_info":null"#), "{out}");
    let out = String::from_utf8(run(&["--text", f.to_str().unwrap()]).stdout).unwrap();
    assert!(
        out.contains("boot loader: GRUB (id 0x7, version 0x0)"),
        "{out}"
    );
    assert!(out.contains("EFI handover 64-bit entry: +0x1200"), "{out}");

    // The same image at rest, as a build leaves it: no loader wrote the header, so none is named.
    b[0x210] = 0;
    let f = scratch("at-rest.img", &b);
    let out = String::from_utf8(run(&[f.to_str().unwrap()]).stdout).unwrap();
    assert!(
        out.contains(
            r#""loader":{"type_of_loader":0,"undefined":false,"id":null,"name":null,"version":null}"#
        ),
        "{out}"
    );
    let out = String::from_utf8(run(&["--text", f.to_str().unwrap()]).stdout).unwrap();
    assert!(out.contains("boot loader: not set"), "{out}");
    assert!(!out.contains("LILO"), "{out}");
}

#[test]
fn cli_size_trailer() {
    // Protocol 2.15, four setup sectors, a payload 16 bytes into the protected-mode code: an LZ4 legacy stream and
    // the four bytes the build appends, 0x0012_3456.
    let mut b = vec![0u8; 0x1000];
    b[0x1f1] = 4;
    b[0x1fe..0x200].copy_from_slice(&0xaa55u16.to_le_bytes());
    b[0x202..0x206].copy_from_slice(b"HdrS");
    b[0x206..0x208].copy_from_slice(&0x020fu16.to_le_bytes());
    b[0x248..0x24c].copy_from_slice(&16u32.to_le_bytes());
    b[0x24c..0x250].copy_from_slice(&12u32.to_le_bytes());
    b[0xa10..0xa1c].copy_from_slice(b"\x02\x21\x4c\x18abcd\x56\x34\x12\0");
    let f = scratch("trailer.img", &b);
    let out = String::from_utf8(run(&[f.to_str().unwrap()]).stdout).unwrap();
    assert!(
        out.contains(
            r#""payload":{"offset":2576,"length":8,"format":"lz4","size_trailer":1193046}"#
        ),
        "{out}"
    );
    let out = String::from_utf8(run(&["--text", f.to_str().unwrap()]).stdout).unwrap();
    for want in [
        "payload: Lz4, bytes 2576..2584",
        "uncompressed size the build appended: 1193046",
    ] {
        assert!(out.contains(want), "missing {want} in {out}");
    }
}

#[test]
fn cli_notes_amplification() {
    // 1000 PT_NOTE headers over one region of 1000 empty notes: a small file that asked for a million notes.
    let (headers, region) = (1000usize, 12_000usize);
    let at = 64 + 56 * headers;
    let mut b = vec![0u8; at + region];
    b[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    b[16] = 2;
    b[18] = 62;
    b[32..40].copy_from_slice(&64u64.to_le_bytes());
    b[54..56].copy_from_slice(&56u16.to_le_bytes());
    b[56..58].copy_from_slice(&(headers as u16).to_le_bytes());
    for i in 0..headers {
        let p = 64 + 56 * i;
        b[p] = 4;
        b[p + 8..p + 16].copy_from_slice(&(at as u64).to_le_bytes());
        b[p + 32..p + 40].copy_from_slice(&(region as u64).to_le_bytes());
    }
    let f = scratch("amp.elf", &b);
    let o = run(&[f.to_str().unwrap()]);
    let out = String::from_utf8(o.stdout).unwrap();
    assert!(out.len() < 200_000, "{} bytes of output", out.len());
    assert!(out.contains("\"notes_truncated\":true"), "no mark");
    let o = run(&["--text", f.to_str().unwrap()]);
    let out = String::from_utf8(o.stdout).unwrap();
    assert!(out.len() < 100_000, "{} bytes of output", out.len());
    assert!(out.contains("warning: notes truncated"), "no mark");
}

/// The salt note's descriptor is as long as the image says; what is printed of it is not.
#[test]
fn cli_build_salt_is_cut() {
    let salt = vec![1u8; 100_000];
    let at = 64 + 56;
    let mut b = vec![0u8; at];
    b[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    b[16] = 2;
    b[18] = 62;
    b[32..40].copy_from_slice(&64u64.to_le_bytes());
    b[54..56].copy_from_slice(&56u16.to_le_bytes());
    b[56..58].copy_from_slice(&1u16.to_le_bytes());
    for w in [6, salt.len() as u32, 0x100] {
        b.extend_from_slice(&w.to_le_bytes());
    }
    b.extend_from_slice(b"Linux\0\0\0");
    b.extend_from_slice(&salt);
    b[64] = 4;
    b[64 + 8..64 + 16].copy_from_slice(&(at as u64).to_le_bytes());
    let len = (b.len() - at) as u64;
    b[64 + 32..64 + 40].copy_from_slice(&len.to_le_bytes());
    let f = scratch("salt.elf", &b);
    for (flag, one) in [("--json", "\\u0001"), ("--text", "\\x01")] {
        let o = run(&[flag, f.to_str().unwrap()]);
        let out = String::from_utf8(o.stdout).unwrap();
        // The first 256 bytes of the salt, and no more.
        assert!(out.contains(&one.repeat(256)), "{flag}");
        assert!(!out.contains(&one.repeat(257)), "{flag}");
        assert!(out.len() < 8_000, "{flag}: {} bytes of output", out.len());
    }
}

/// Names and strings come from the image: none of them may reach the terminal as a control character.
#[test]
fn cli_control_characters_escaped() {
    let mut uimage = vec![0u8; 64];
    uimage[..4].copy_from_slice(&0x2705_1956u32.to_be_bytes());
    let name = b"\x1b[2J\x1b[31mX\nok: \xc2\x9b\x7f";
    uimage[32..32 + name.len()].copy_from_slice(name);

    // The vmlinux of the other tests, with an escape in a note name and in the build salt.
    let mut elf = vmlinux_elf();
    let at = |b: &[u8], w: &[u8]| b.windows(w.len()).position(|x| x == w).unwrap();
    let gnu = at(&elf, b"GNU\0");
    elf[gnu] = 0x1b;
    let salty = at(&elf, b"salty");
    elf[salty] = 0x1b;

    // An x86 version string.
    let mut x86 = vec![0u8; 0x2000];
    x86[0x1f1] = 4;
    x86[0x1fe..0x200].copy_from_slice(&0xaa55u16.to_le_bytes());
    x86[0x202..0x206].copy_from_slice(b"HdrS");
    x86[0x206..0x208].copy_from_slice(&0x020fu16.to_le_bytes());
    x86[0x20e..0x210].copy_from_slice(&0x400u16.to_le_bytes());
    x86[0x600..0x607].copy_from_slice(b"6.1\x1b]0;");

    for (name, image) in [("esc.uimage", uimage), ("esc.elf", elf), ("esc.x86", x86)] {
        let f = scratch(name, &image);
        for flag in ["--text", "--json"] {
            let o = run(&[flag, f.to_str().unwrap()]);
            let out = String::from_utf8(o.stdout).unwrap();
            let raw: Vec<char> = out
                .chars()
                .filter(|&c| c.is_control() && c != '\n')
                .collect();
            assert!(raw.is_empty(), "{name} {flag}: {raw:?}");
            assert!(
                out.contains("1b") || out.contains("x1b"),
                "{name} {flag}: {out}"
            );
        }
    }
    let f = scratch("esc2.uimage", &{
        let mut u = vec![0u8; 64];
        u[..4].copy_from_slice(&0x2705_1956u32.to_be_bytes());
        u[32..35].copy_from_slice(b"a\nb");
        u
    });
    let o = run(&["--text", f.to_str().unwrap()]);
    let out = String::from_utf8(o.stdout).unwrap();
    assert!(out.contains(r#"name "a\x0ab""#), "{out}");
}

#[cfg(any(windows, target_os = "linux"))]
#[test]
fn cli_non_unicode_file_name() {
    #[cfg(windows)]
    let name = {
        use std::os::windows::ffi::OsStringExt;
        std::ffi::OsString::from_wide(&[b'n'.into(), 0xd800, b'n'.into()])
    };
    #[cfg(target_os = "linux")]
    let name = {
        use std::os::unix::ffi::OsStringExt;
        std::ffi::OsString::from_vec(vec![b'n', 0xff, b'n'])
    };
    let dir = scratch("seed", b"").parent().unwrap().to_path_buf();
    let path = dir.join(name);
    std::fs::write(&path, arm64()).unwrap();
    let o = Command::new(env!("CARGO_BIN_EXE_vmlinuxkit"))
        .arg(&path)
        .output()
        .unwrap();
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(String::from_utf8(o.stdout).unwrap().contains("arm64-image"));
}
