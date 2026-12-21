//! End-to-end tests of the `bootkit-cli` binary. Inputs are built in memory and written to a
//! per-test temporary directory that is removed afterwards; nothing is read from outside it.

use std::path::PathBuf;
use std::process::{Command, Output};

struct Tmp(PathBuf);

impl Tmp {
    fn new(name: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("bootkit-cli-test-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        Tmp(dir)
    }
    fn file(&self, name: &str, data: &[u8]) -> String {
        let p = self.0.join(name);
        std::fs::write(&p, data).unwrap();
        p.to_str().unwrap().to_string()
    }
}

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_bootkit-cli"))
        .args(args)
        .output()
        .unwrap()
}

fn out(o: &Output) -> String {
    String::from_utf8(o.stdout.clone()).unwrap()
}

#[test]
fn entry_json_and_boot_counting_from_the_file_name() {
    let tmp = Tmp::new("entry");
    let p = tmp.file(
        "os-6.1+2-1.conf",
        b"title Example \"OS\"\nlinux /vmlinuz\nuki /u.efi\nmystery 1\n",
    );
    let o = run(&["entry", &p]);
    assert_eq!(o.status.code(), Some(0));
    let s = out(&o);
    assert!(s.starts_with("{\"ok\":true,\"kind\":\"entry\""), "{s}");
    assert!(s.contains("\"title\":\"Example \\\"OS\\\"\""), "{s}");
    assert!(
        s.contains("{\"kind\":\"Linux\",\"value\":\"/vmlinuz\"}"),
        "{s}"
    );
    assert!(s.contains("{\"kind\":\"Uki\",\"value\":\"/u.efi\"}"), "{s}");
    assert!(
        s.contains("\"boot_counting\":{\"tries_left\":2,\"tries_done\":1,\"bad\":false}"),
        "{s}"
    );
    assert!(s.contains("\"unknown_keys\":[\"mystery\"]"), "{s}");
    let t2 = run(&["entry", "--text", &p]);
    assert!(out(&t2).contains("names Linux: /vmlinuz (not read; see vmlinuxkit)"));
}

#[test]
fn sector_sbat_loader_grub() {
    let tmp = Tmp::new("others");
    let mut sec = vec![0u8; 512];
    sec[..3].copy_from_slice(&[0xEB, 0x3C, 0x90]);
    sec[3..11].copy_from_slice(b"NTFS    ");
    sec[510] = 0x55;
    sec[511] = 0xAA;
    let s = out(&run(&["sector", &tmp.file("s.bin", &sec)]));
    assert!(
        s.contains("\"signature_ok\":true") && s.contains("\"ntfs_oem\":true"),
        "{s}"
    );
    assert!(s.contains("\"jump\":\"ShortWithNop\""), "{s}");

    let s = out(&run(&[
        "sbat",
        &tmp.file("sbat.csv", b"sbat,1\ngrub,2,Vendor,pkg,1.0,http://x\n"),
    ]));
    assert!(s.contains("\"component\":\"grub\",\"generation\":2"), "{s}");

    let s = out(&run(&[
        "loader",
        &tmp.file("loader.conf", b"timeout 3\nweird x\n"),
    ]));
    assert!(
        s.contains("{\"name\":\"timeout\",\"value\":\"3\",\"known\":true}"),
        "{s}"
    );
    assert!(s.contains("\"known\":false"), "{s}");

    let s = out(&run(&[
        "grub",
        &tmp.file("grub.cfg", b"menuentry 'A' {\n  linux /k\n}\n"),
    ]));
    assert!(
        s.contains("\"text_scan_only\":true") && s.contains("\"title\":\"A\""),
        "{s}"
    );
}

#[test]
fn sector_reads_only_the_first_4096_bytes() {
    let tmp = Tmp::new("sector-big");
    let mut big = vec![0u8; 3_000_000];
    big[510] = 0x55;
    big[511] = 0xAA;
    let o = run(&["sector", &tmp.file("big.img", &big)]);
    assert_eq!(
        o.status.code(),
        Some(0),
        "a large image is not a limit error for `sector`"
    );
}

#[test]
fn bcd_is_reported_unsupported() {
    let tmp = Tmp::new("bcd");
    let o = run(&["bcd", &tmp.file("BCD", b"regf")]);
    assert_eq!(o.status.code(), Some(5));
    assert!(out(&o).contains("\"kind\":\"unsupported\""));
}

#[test]
fn limits_usage_and_special_files() {
    let tmp = Tmp::new("errors");
    let p = tmp.file("e.conf", &vec![b'a'; 2000]);
    let o = run(&["entry", "--max-bytes", "1000", &p]);
    assert_eq!(o.status.code(), Some(3));
    assert!(out(&o).contains("\"kind\":\"limit\""));
    assert_eq!(
        run(&["entry", "--max-bytes", "0", &p]).status.code(),
        Some(4)
    );
    assert_eq!(
        run(&["entry", "--max-bytes", "99999999999", &p])
            .status
            .code(),
        Some(4)
    );
    assert_eq!(run(&["frobnicate", &p]).status.code(), Some(4));
    assert_eq!(run(&["entry"]).status.code(), Some(4));
    assert_eq!(run(&["entry", "--bogus", &p]).status.code(), Some(4));
    let dir = tmp.0.to_str().unwrap();
    assert_eq!(
        run(&["entry", dir]).status.code(),
        Some(4),
        "a directory is not a file"
    );
    assert_eq!(
        run(&["entry", &format!("{dir}/missing")]).status.code(),
        Some(4)
    );
    assert_eq!(
        run(&["sector", &tmp.file("short", &[0u8; 511])])
            .status
            .code(),
        Some(2)
    );
}

#[test]
fn hostile_input_never_crashes_and_output_is_bounded() {
    let tmp = Tmp::new("hostile");
    // Deterministic pseudo-random bytes (xorshift), plus control characters and unbalanced braces.
    let mut state = 0x1234_5678_9abc_def0_u64;
    let mut noise = Vec::new();
    for _ in 0..60_000 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        noise.push(state.to_le_bytes()[0]);
    }
    let nasty: Vec<u8> =
        b"menuentry '\x01\x02 {{{ } }} \\\"\n\n\"unterminated\nset a=\n,\n,,,,\n".repeat(500);
    for (i, data) in [noise, nasty].iter().enumerate() {
        let p = tmp.file(&format!("in{i}"), data);
        for cmd in [
            "sector", "entry", "sbat", "identify", "loader", "grub", "grubenv", "eltorito",
        ] {
            let o = run(&[cmd, &p]);
            let code = o.status.code().unwrap();
            assert!(matches!(code, 0 | 2), "{cmd} on input {i}: exit {code}");
            assert!(
                o.stdout.len() <= data.len() * 6 + 4096,
                "{cmd}: output {} bytes",
                o.stdout.len()
            );
            let s = out(&o);
            assert!(
                s.starts_with('{') && s.ends_with("}\n"),
                "{cmd}: one JSON line"
            );
            assert_eq!(
                s.matches('\n').count(),
                1,
                "{cmd}: control characters are escaped"
            );
        }
    }
}

#[test]
fn eltorito_reads_the_boot_record_and_catalog_from_an_image() {
    let tmp = Tmp::new("eltorito");
    let mut img = vec![0u8; 20 * 2048];
    let rec = 17 * 2048;
    img[rec + 1..rec + 6].copy_from_slice(b"CD001");
    img[rec + 6] = 1;
    img[rec + 7..rec + 30].copy_from_slice(b"EL TORITO SPECIFICATION");
    img[rec + 0x47..rec + 0x4B].copy_from_slice(&19u32.to_le_bytes());
    let cat = 19 * 2048;
    img[cat] = 1;
    img[cat + 4..cat + 11].copy_from_slice(b"ACME CD");
    img[cat + 0x1E] = 0x55;
    img[cat + 0x1F] = 0xAA;
    let sum = img[cat..cat + 32].chunks_exact(2).fold(0u16, |a, w| {
        a.wrapping_add(u16::from_le_bytes([w[0], w[1]]))
    });
    img[cat + 0x1C..cat + 0x1E].copy_from_slice(&0u16.wrapping_sub(sum).to_le_bytes());
    img[cat + 32] = 0x88;
    img[cat + 38..cat + 40].copy_from_slice(&4u16.to_le_bytes());
    img[cat + 40..cat + 44].copy_from_slice(&21u32.to_le_bytes());
    // a final section header with one entry: ATAPI and SCSI bits, criteria type 1 and its bytes
    img[cat + 64] = 0x91;
    img[cat + 66] = 1;
    img[cat + 96] = 0x88;
    img[cat + 97] = 0xC0;
    img[cat + 108] = 1;
    img[cat + 109] = 0xAB;
    img[cat + 127] = 0xCD;
    let o = run(&["eltorito", &tmp.file("a.iso", &img)]);
    assert_eq!(o.status.code(), Some(0), "{}", out(&o));
    let s = out(&o);
    assert!(s.contains("\"catalog_sector\":19"), "{s}");
    assert!(
        s.contains("\"type\":\"boot\",\"bootable\":true,\"media_type\":0"),
        "{s}"
    );
    assert!(s.contains("\"sector_count\":4,\"load_rba\":21"), "{s}");
    let criteria = format!("ab{}cd", "00".repeat(17));
    assert!(
        s.contains("\"section_entry\":false,\"continuation\":false,\"atapi_driver\":false,\"scsi_driver\":false,\"selection_criteria_type\":null,\"selection_criteria_hex\":null}"),
        "{s}"
    );
    assert!(
        s.contains(&format!(
            "\"section_entry\":true,\"continuation\":false,\"atapi_driver\":true,\"scsi_driver\":true,\"selection_criteria_type\":1,\"selection_criteria_hex\":\"{criteria}\"}}"
        )),
        "{s}"
    );
    let t = out(&run(&["eltorito", "--text", &tmp.file("t.iso", &img)]));
    assert!(
        t.contains(&format!(
            "ATAPI driver: yes, SCSI drivers: yes, selection criteria type 1: {criteria}"
        )),
        "{t}"
    );
    assert_eq!(t.matches("ATAPI driver").count(), 1, "{t}");
    // an image without a boot record, a short image, and a catalog pointer past the end are invalid
    assert_eq!(
        run(&["eltorito", &tmp.file("plain.iso", &vec![0u8; 40_000])])
            .status
            .code(),
        Some(2)
    );
    assert_eq!(
        run(&["eltorito", &tmp.file("short.iso", &[0u8; 100])])
            .status
            .code(),
        Some(2)
    );
    let mut far = img.clone();
    far[rec + 0x47..rec + 0x4B].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(
        run(&["eltorito", &tmp.file("far.iso", &far)]).status.code(),
        Some(2)
    );
}

#[test]
fn grub_text_view_does_not_grow_with_the_square_of_the_nesting() {
    let tmp = Tmp::new("nesting");
    let input = "submenu s {\nx\n".repeat(2000);
    let o = run(&["grub", "--text", &tmp.file("grub.cfg", input.as_bytes())]);
    assert_eq!(o.status.code(), Some(0));
    assert!(
        o.stdout.len() < 10 * input.len(),
        "{} bytes from {}",
        o.stdout.len(),
        input.len()
    );
}

const ENV_SIG: &[u8] = b"# GRUB Environment Block\n";

/// A 1024-byte block: the signature, `body`, then `#` padding.
fn env_block(body: &[u8]) -> Vec<u8> {
    let mut b = ENV_SIG.to_vec();
    b.extend_from_slice(body);
    b.resize(1024, b'#');
    b
}

#[test]
fn grubenv_prints_variables_free_space_and_escapes_bytes() {
    let tmp = Tmp::new("grubenv");
    let body = b"saved_entry=Fedora\nnext_entry=a\\\nb\\\\c\n\xff\"q=\x01\xe9\n";
    let block = env_block(body);
    let free = 1024 - ENV_SIG.len() - body.len();
    let o = run(&["grubenv", &tmp.file("grubenv", &block)]);
    assert_eq!(o.status.code(), Some(0), "{}", out(&o));
    let s = out(&o);
    assert!(s.starts_with("{\"ok\":true,\"kind\":\"grubenv\""), "{s}");
    assert!(
        s.contains("{\"name\":\"saved_entry\",\"name_hex\":\"73617665645f656e747279\",\"value\":\"Fedora\",\"value_hex\":\"4665646f7261\"}"),
        "{s}"
    );
    // a backslash-escaped line feed and backslash are unescaped by the library, then escaped for display
    assert!(
        s.contains("\"value\":\"a\\\\x0ab\\\\\\\\c\",\"value_hex\":\"610a625c63\""),
        "{s}"
    );
    // non-UTF-8 and control bytes in a name and a value
    assert!(
        s.contains("\"name\":\"\\\\xff\\\"q\",\"name_hex\":\"ff2271\",\"value\":\"\\\\x01\\\\xe9\",\"value_hex\":\"01e9\""),
        "{s}"
    );
    assert!(
        s.contains(&format!(
            "\"free_bytes\":{free},\"stopped_at\":null,\"external_env_block\":false}}"
        )),
        "{s}"
    );
    assert_eq!(s.matches('\n').count(), 1, "one JSON line");
    let t = out(&run(&["grubenv", "--text", &tmp.file("g2", &block)]));
    assert!(t.contains("saved_entry = Fedora\n"), "{t}");
    assert!(t.contains("next_entry = a\\x0ab\\\\c\n"), "{t}");
    assert!(t.contains("\\xff\"q = \\x01\\xe9\n"), "{t}");
    assert!(t.contains(&format!("free space: {free} bytes\n")), "{t}");
    assert!(!t.contains("damaged") && !t.contains("not followed"), "{t}");
}

#[test]
fn grubenv_reports_a_damaged_record_and_missing_padding() {
    let tmp = Tmp::new("grubenv-damaged");
    // `b` has no `=`: the reading stops at its offset, after the variable before it
    let block = env_block(b"a=1\nb\n");
    let at = ENV_SIG.len() + 4;
    let s = out(&run(&["grubenv", &tmp.file("g", &block)]));
    assert!(s.contains("\"name\":\"a\""), "{s}");
    assert!(s.contains(&format!("\"stopped_at\":{at},")), "{s}");
    let t = out(&run(&["grubenv", "--text", &tmp.file("g2", &block)]));
    assert!(
        t.contains(&format!(
            "damaged record at offset {at}: reading stopped there"
        )),
        "{t}"
    );
    // no padding after a line feed: no free space is reported
    let mut bare = ENV_SIG.to_vec();
    bare.extend_from_slice(b"a=1");
    bare.push(b'\n');
    bare.extend_from_slice(b"#x");
    let p = tmp.file("bare", &bare);
    let s = out(&run(&["grubenv", &p]));
    assert!(s.contains("\"free_bytes\":null"), "{s}");
    assert!(out(&run(&["grubenv", "--text", &p])).contains("free space: none"));
    // the signature alone, and bytes without it, are not an environment block
    for (name, data) in [("sig", ENV_SIG), ("none", b"a=1\n#####")] {
        let o = run(&["grubenv", &tmp.file(name, data)]);
        assert_eq!(o.status.code(), Some(2), "{name}");
        assert!(out(&o).contains("\"kind\":\"invalid\""));
    }
}

#[test]
fn grubenv_reports_env_block_and_does_not_follow_it() {
    let tmp = Tmp::new("grubenv-external");
    // the named file exists and is a valid block; nothing from it may appear
    let other = tmp.file("other", &env_block(b"leaked=yes\n"));
    let block = env_block(format!("env_block={other}\n").as_bytes());
    let p = tmp.file("grubenv", &block);
    let s = out(&run(&["grubenv", &p]));
    assert!(s.contains("\"external_env_block\":true"), "{s}");
    assert!(!s.contains("leaked"), "{s}");
    let t = out(&run(&["grubenv", "--text", &p]));
    assert!(t.contains("env_block names a second block"), "{t}");
    assert!(!t.contains("leaked"), "{t}");
}

#[test]
fn grubenv_is_bounded_by_max_bytes() {
    let tmp = Tmp::new("grubenv-limit");
    let p = tmp.file("grubenv", &env_block(b"a=1\n"));
    assert_eq!(run(&["grubenv", &p]).status.code(), Some(0));
    assert_eq!(
        run(&["grubenv", "--max-bytes", "1023", &p]).status.code(),
        Some(3)
    );
    assert_eq!(
        run(&["grubenv", "--max-bytes", "1024", &p]).status.code(),
        Some(0)
    );
    assert_eq!(
        run(&["grubenv", &format!("{}/missing", tmp.0.to_str().unwrap())])
            .status
            .code(),
        Some(4)
    );
}

#[test]
fn grubenv_hostile_blocks_never_crash_and_output_stays_linear() {
    let tmp = Tmp::new("grubenv-hostile");
    let mut state = 0x0fed_cba9_8765_4321_u64;
    let mut noise = ENV_SIG.to_vec();
    for _ in 0..60_000 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        noise.push(state.to_le_bytes()[0]);
    }
    let mut empties = ENV_SIG.to_vec();
    empties.extend_from_slice(&b"=\n".repeat(30_000));
    let mut escapes = ENV_SIG.to_vec();
    escapes.extend_from_slice(&b"a=\\\\\\\n".repeat(10_000));
    escapes.extend_from_slice(b"z=\\");
    for (i, data) in [noise, empties, escapes].iter().enumerate() {
        let o = run(&["grubenv", &tmp.file(&format!("in{i}"), data)]);
        let code = o.status.code().unwrap();
        assert_eq!(code, 0, "input {i}: exit {code}");
        assert!(
            o.stdout.len() <= data.len() * 40 + 4096,
            "input {i}: output {} bytes",
            o.stdout.len()
        );
        let s = out(&o);
        assert!(s.starts_with('{') && s.ends_with("}\n"));
        assert_eq!(s.matches('\n').count(), 1, "input {i}: one line");
        let t = run(&["grubenv", "--text", &tmp.file(&format!("t{i}"), data)]);
        assert_eq!(t.status.code(), Some(0));
        assert!(t.stdout.len() <= data.len() * 8 + 4096);
    }
}

// ---- PE images (`sbat`, `identify`) and the FAT and hybrid reports of `sector` ----

fn put16(b: &mut [u8], at: usize, v: u16) {
    b[at..at + 2].copy_from_slice(&v.to_le_bytes());
}

fn put32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

const AMD64: u16 = 0x8664;

/// A minimal PE32+ image built by hand: DOS pointer at 0x3C, `PE\0\0` at 0x80, a COFF header, a 112-byte optional
/// header with no data directories, the section headers, then each section's raw data from 0x200 on (padded to 0x200).
/// Field offsets are those `pekit` records as P3, P9 and P15 in its `docs/sources.md`; the builder is a copy of the
/// idea in the library's `tests/common/mod.rs`, which this crate's tests do not depend on.
fn pe(machine: u16, subsystem: u16, sections: &[(&str, &[u8])]) -> Vec<u8> {
    let count = u32::try_from(sections.len()).unwrap();
    let mut b = vec![0u8; 0x200];
    b[..2].copy_from_slice(b"MZ");
    put32(&mut b, 0x3C, 0x80);
    b[0x80..0x84].copy_from_slice(b"PE\0\0");
    let coff = 0x84;
    put16(&mut b, coff, machine);
    put16(&mut b, coff + 2, u16::try_from(sections.len()).unwrap());
    put16(&mut b, coff + 16, 112);
    let opt = coff + 20;
    put16(&mut b, opt, 0x20B);
    put32(&mut b, opt + 32, 0x1000); // SectionAlignment
    put32(&mut b, opt + 36, 0x200); // FileAlignment
    put32(&mut b, opt + 56, 0x1000 * (count + 1)); // SizeOfImage
    put32(&mut b, opt + 60, 0x200); // SizeOfHeaders
    put16(&mut b, opt + 68, subsystem);
    let table = opt + 112;
    let mut next = 0x200usize;
    for (i, (name, data)) in sections.iter().enumerate() {
        let h = table + 40 * i;
        b[h..h + name.len()].copy_from_slice(name.as_bytes());
        let raw = data.len().div_ceil(0x200) * 0x200;
        put32(&mut b, h + 8, u32::try_from(data.len()).unwrap());
        put32(&mut b, h + 12, 0x1000 * (u32::try_from(i).unwrap() + 1));
        put32(&mut b, h + 16, u32::try_from(raw).unwrap());
        put32(&mut b, h + 20, u32::try_from(next).unwrap());
        next += raw;
    }
    for (_, data) in sections {
        let mut d = data.to_vec();
        d.resize(data.len().div_ceil(0x200) * 0x200, 0);
        b.extend_from_slice(&d);
    }
    b
}

const SBAT_TEXT: &[u8] =
    b"sbat,1,SBAT Version,sbat,1,https://example.org\ngrub,2,Vendor,grub2,2.06,http://x\n";

#[test]
fn sbat_reads_the_sbat_section_of_a_pe_image() {
    let tmp = Tmp::new("sbat-pe");
    // padding after the text (the raw size is rounded up to 0x200) is not part of it
    let img = pe(AMD64, 10, &[(".text", &[0x90; 40]), (".sbat", SBAT_TEXT)]);
    let p = tmp.file("shim.efi", &img);
    let o = run(&["sbat", &p]);
    assert_eq!(o.status.code(), Some(0), "{}", out(&o));
    let s = out(&o);
    assert!(
        s.starts_with("{\"ok\":true,\"kind\":\"sbat\",\"source\":\"pe_section\",\"entries\":["),
        "{s}"
    );
    assert!(
        s.contains("{\"component\":\"sbat\",\"generation\":1,\"vendor_name\":\"SBAT Version\",\"package_name\":\"sbat\",\"version\":\"1\",\"url\":\"https://example.org\"}"),
        "{s}"
    );
    assert!(s.contains("\"component\":\"grub\",\"generation\":2"), "{s}");
    assert_eq!(s.matches("\"component\"").count(), 2, "{s}");
    let t = out(&run(&["sbat", "--text", &p]));
    assert_eq!(t, "sbat generation 1\ngrub generation 2\n");
    // an empty section is no entries, not an error
    let empty = tmp.file("empty.efi", &pe(AMD64, 10, &[(".sbat", b"")]));
    assert_eq!(
        out(&run(&["sbat", &empty])),
        "{\"ok\":true,\"kind\":\"sbat\",\"source\":\"pe_section\",\"entries\":[]}\n"
    );
}

#[test]
fn sbat_names_a_missing_a_duplicate_and_a_bad_section() {
    let tmp = Tmp::new("sbat-pe-errors");
    let kind_of = |img: &[u8], name: &str| {
        let o = run(&["sbat", &tmp.file(name, img)]);
        (o.status.code(), out(&o))
    };
    // no section, and names that only look like `.sbat`
    for (i, name) in [".text", ".sbatx", ".SBAT", "sbat", ".sba"]
        .into_iter()
        .enumerate()
    {
        let (code, s) = kind_of(&pe(AMD64, 10, &[(name, SBAT_TEXT)]), &format!("m{i}"));
        assert_eq!(code, Some(2), "{name}");
        assert!(
            s.starts_with("{\"ok\":false,\"error\":{\"kind\":\"missing_section\","),
            "{name}: {s}"
        );
    }
    let (code, s) = kind_of(&pe(AMD64, 10, &[]), "none");
    assert_eq!(code, Some(2));
    assert!(s.contains("\"kind\":\"missing_section\""), "{s}");
    // two sections of that name: none is chosen
    let (code, s) = kind_of(
        &pe(AMD64, 10, &[(".sbat", SBAT_TEXT), (".sbat", b"x,9\n")]),
        "dup",
    );
    assert_eq!(code, Some(2));
    assert!(
        s.starts_with("{\"ok\":false,\"error\":{\"kind\":\"duplicate_section\","),
        "{s}"
    );
    assert!(!s.contains("\"component\""), "{s}");
    // a section whose text is not SBAT is `invalid`, and so is an image whose headers are cut off
    let (code, s) = kind_of(&pe(AMD64, 10, &[(".sbat", b"sbat\n")]), "text");
    assert_eq!(code, Some(2));
    assert!(s.contains("\"kind\":\"invalid\""), "{s}");
    let img = pe(AMD64, 10, &[(".sbat", SBAT_TEXT)]);
    let (code, s) = kind_of(&img[..0x100], "cut");
    assert_eq!(code, Some(2));
    assert!(s.contains("\"kind\":\"invalid\""), "{s}");
    // a section whose raw range lies past the end of the file
    let (code, s) = kind_of(&img[..0x300], "past");
    assert_eq!(code, Some(2), "{s}");
    assert!(s.contains("\"kind\":\"invalid\""), "{s}");
    // a bare `MZ` is an image that is not one
    let (code, s) = kind_of(b"MZ", "bare");
    assert_eq!(code, Some(2));
    assert!(s.contains("\"kind\":\"invalid\""), "{s}");
}

#[test]
fn sbat_text_is_not_mistaken_for_an_image() {
    let tmp = Tmp::new("sbat-text");
    // a component named `MZ` is text: `MZ` followed by a comma is not taken for a DOS header
    let o = run(&["sbat", &tmp.file("mz", b"MZ,3,V\nsbat,1\n")]);
    assert_eq!(o.status.code(), Some(0), "{}", out(&o));
    assert_eq!(
        out(&o),
        "{\"ok\":true,\"kind\":\"sbat\",\"entries\":[{\"component\":\"MZ\",\"generation\":3,\"vendor_name\":\"V\",\"package_name\":null,\"version\":null,\"url\":null},{\"component\":\"sbat\",\"generation\":1,\"vendor_name\":null,\"package_name\":null,\"version\":null,\"url\":null}]}\n"
    );
    // the text form has no `source` key, as before
    let s = out(&run(&["sbat", &tmp.file("t", b"sbat,1\n")]));
    assert!(!s.contains("source"), "{s}");
    // an image is not text: handing one to the text reader would be an ASCII error, the image path reads it
    let img = pe(AMD64, 10, &[(".sbat", b"sbat,1\n")]);
    assert_eq!(run(&["sbat", &tmp.file("i", &img)]).status.code(), Some(0));
}

#[test]
fn identify_describes_the_headers_of_a_pe_image() {
    let tmp = Tmp::new("identify");
    let p = tmp.file("winload.efi", &pe(AMD64, 16, &[]));
    let o = run(&["identify", &p]);
    assert_eq!(o.status.code(), Some(0), "{}", out(&o));
    assert_eq!(
        out(&o),
        "{\"ok\":true,\"kind\":\"identify\",\"machine\":34404,\"machine_name\":\"AMD64\",\"subsystem\":16,\"subsystem_name\":\"WINDOWS_BOOT_APPLICATION\",\"class\":\"WindowsBootApplication\"}\n"
    );
    assert_eq!(
        out(&run(&["identify", "--text", &p])),
        "machine: 0x8664 (AMD64)\nsubsystem: 16 (WINDOWS_BOOT_APPLICATION)\nclass: WindowsBootApplication\n"
    );
    // the EFI subsystems are a class of their own, and an unnamed value has no name
    let s = out(&run(&["identify", &tmp.file("efi", &pe(0xAA64, 10, &[]))]));
    assert!(
        s.contains("\"machine_name\":\"ARM64\",\"subsystem\":10,\"subsystem_name\":\"EFI_APPLICATION\",\"class\":\"Efi\""),
        "{s}"
    );
    let q = tmp.file("odd", &pe(0x1234, 15, &[]));
    let s = out(&run(&["identify", &q]));
    assert!(
        s.contains("\"machine\":4660,\"machine_name\":null,\"subsystem\":15,\"subsystem_name\":null,\"class\":\"Other\""),
        "{s}"
    );
    assert!(out(&run(&["identify", "--text", &q])).contains("(unnamed)"));
    // not an image: `invalid`, and a missing file is `io`
    for (name, data) in [("zero", vec![0u8; 600]), ("short", b"MZ".to_vec())] {
        let o = run(&["identify", &tmp.file(name, &data)]);
        assert_eq!(o.status.code(), Some(2), "{name}");
        assert!(out(&o).contains("\"kind\":\"invalid\""), "{name}");
    }
    let dir = tmp.0.to_str().unwrap();
    assert_eq!(
        run(&["identify", &format!("{dir}/missing")]).status.code(),
        Some(4)
    );
    assert_eq!(run(&["identify"]).status.code(), Some(4));
}

#[test]
fn pe_commands_are_bounded_by_max_bytes() {
    let tmp = Tmp::new("pe-limit");
    let img = pe(AMD64, 10, &[(".sbat", SBAT_TEXT)]);
    let p = tmp.file("a.efi", &img);
    let len = img.len().to_string();
    let below = (img.len() - 1).to_string();
    for cmd in ["sbat", "identify"] {
        assert_eq!(
            run(&[cmd, "--max-bytes", &len, &p]).status.code(),
            Some(0),
            "{cmd}"
        );
        let o = run(&[cmd, "--max-bytes", &below, &p]);
        assert_eq!(o.status.code(), Some(3), "{cmd}: never truncated to fit");
        assert!(out(&o).contains("\"kind\":\"limit\""), "{cmd}");
    }
    // the default cap lets a typical image through only when it fits; a 2 MiB image is over it
    let mut big = pe(AMD64, 10, &[(".sbat", SBAT_TEXT)]);
    big.resize(2 << 20, 0);
    let bp = tmp.file("big.efi", &big);
    assert_eq!(run(&["identify", &bp]).status.code(), Some(3));
    assert_eq!(
        run(&["identify", "--max-bytes", "4194304", &bp])
            .status
            .code(),
        Some(0)
    );
}

#[test]
fn pe_hostile_input_never_crashes_and_output_is_bounded() {
    let tmp = Tmp::new("pe-hostile");
    let img = pe(AMD64, 10, &[(".text", &[0xCC; 700]), (".sbat", SBAT_TEXT)]);
    let mut inputs: Vec<Vec<u8>> = Vec::new();
    // every cut around the headers and the section data
    for n in [
        0usize,
        2,
        0x3C,
        0x80,
        0x98,
        0x100,
        0x1FF,
        0x200,
        0x500,
        img.len() - 1,
    ] {
        inputs.push(img[..n.min(img.len())].to_vec());
    }
    // one field at a time set to an extreme: e_lfanew, the section count, the optional header size, a
    // section's raw size and pointer, and the raw size on the `.sbat` header itself
    let table = 0x84 + 20 + 112;
    for (at, wide) in [
        (0x3C, true),
        (0x86, false),
        (0x84 + 16, false),
        (table + 16, true),
        (table + 20, true),
        (table + 40 + 16, true),
        (table + 40 + 20, true),
    ] {
        let mut m = img.clone();
        if wide {
            put32(&mut m, at, u32::MAX);
        } else {
            put16(&mut m, at, u16::MAX);
        }
        inputs.push(m);
    }
    // 'MZ' then noise, and a section that is a megabyte of NUL padding (text that is all padding)
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let mut noise = b"MZ".to_vec();
    for _ in 0..60_000 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        noise.push(state.to_le_bytes()[0]);
    }
    inputs.push(noise);
    inputs.push(pe(AMD64, 10, &[(".sbat", &vec![0u8; 900_000])]));
    // 20,000 one-field lines: a fixed amount of output per line, so at most a fixed multiple of the input
    inputs.push(pe(AMD64, 10, &[(".sbat", &b"a,1\n".repeat(20_000))]));
    for (i, data) in inputs.iter().enumerate() {
        let p = tmp.file(&format!("in{i}"), data);
        for cmd in ["sbat", "identify"] {
            // the human view too, for the inputs that print something
            for text in [false, i + 3 >= inputs.len()] {
                let args: Vec<&str> = if text {
                    vec![cmd, "--text", &p]
                } else {
                    vec![cmd, &p]
                };
                let o = run(&args);
                let code = o.status.code().unwrap();
                assert!(matches!(code, 0 | 2), "{cmd} on input {i}: exit {code}");
                assert!(
                    o.stdout.len() <= data.len() * 40 + 4096,
                    "{cmd} on input {i}: output {} bytes",
                    o.stdout.len()
                );
                let s = out(&o);
                if !text {
                    assert!(s.starts_with('{') && s.ends_with("}\n"), "{cmd} {i}");
                    assert_eq!(s.matches('\n').count(), 1, "{cmd} {i}: one line");
                }
            }
        }
    }
}

fn fat_base(rsvd: u16, root_ent: u16, media: u8) -> [u8; 512] {
    let mut s = [0u8; 512];
    s[0..3].copy_from_slice(&[0xEB, 0x3C, 0x90]);
    s[3..11].copy_from_slice(b"MSWIN4.1");
    put16(&mut s, 11, 512);
    s[13] = 1;
    put16(&mut s, 14, rsvd);
    s[16] = 2;
    put16(&mut s, 17, root_ent);
    s[21] = media;
    s[510] = 0x55;
    s[511] = 0xAA;
    s
}

/// 2,847 data clusters: FAT12 (fatgen103 geometry, as in the library's `tests/vbr.rs`).
fn fat12() -> [u8; 512] {
    let mut s = fat_base(1, 224, 0xF0);
    put16(&mut s, 19, 2880);
    put16(&mut s, 22, 9);
    s[54..62].copy_from_slice(b"FAT12   ");
    s
}

/// 9,971 data clusters: FAT16.
fn fat16() -> [u8; 512] {
    let mut s = fat_base(1, 512, 0xF8);
    s[13] = 4;
    put16(&mut s, 19, 40000);
    put16(&mut s, 22, 40);
    s[54..62].copy_from_slice(b"FAT16   ");
    s
}

/// 68,768 data clusters: FAT32; only its first sector is supplied.
fn fat32() -> [u8; 512] {
    let mut s = fat_base(32, 0, 0xF8);
    put32(&mut s, 32, 70000);
    put32(&mut s, 36, 600);
    put32(&mut s, 44, 2);
    put16(&mut s, 48, 1);
    put16(&mut s, 50, 6);
    s[82..90].copy_from_slice(b"FAT32   ");
    s
}

#[test]
fn sector_adds_the_fat_boot_code_extent_and_nothing_else_changes() {
    let tmp = Tmp::new("sector-fat");
    // FAT12 and FAT16: the code starts at 62; the bytes at 54..62 are `BS_FilSysType`, not code
    for (name, mut s, kind) in [("12", fat12(), "Fat12"), ("16", fat16(), "Fat16")] {
        let none = out(&run(&["sector", &tmp.file(name, &s)]));
        assert!(
            none.ends_with(&format!(
                "\"code_extent\":[0,61],\"fat_boot_code\":{{\"kind\":\"{kind}\",\"code_start\":62,\"code_end\":510,\"extent\":null}}}}\n"
            )),
            "{none}"
        );
        s[100] = 0xCD;
        s[300] = 0x01;
        let q = tmp.file(&format!("{name}c"), &s);
        let j = out(&run(&["sector", &q]));
        assert!(
            j.contains(&format!(
                "\"fat_boot_code\":{{\"kind\":\"{kind}\",\"code_start\":62,\"code_end\":510,\"extent\":[100,300]}}"
            )),
            "{j}"
        );
        // the existing fields are those the first 440 bytes always gave, and are still where they were
        assert!(
            j.starts_with("{\"ok\":true,\"kind\":\"sector\",\"signature_ok\":true,\"jump\":\"ShortWithNop\",\"oem_name_ascii\":\"MSWIN4.1\","),
            "{j}"
        );
        assert!(j.contains("\"code_extent\":[0,300]"), "{j}");
        let t = out(&run(&["sector", "--text", &q]));
        assert!(
            t.ends_with(&format!(
                "FAT volume boot record ({kind}): boot code 62..510, non-zero code: offsets 100..=300\n"
            )),
            "{t}"
        );
        assert!(t.contains("non-zero code in first 440 bytes"), "{t}");
    }
    // FAT32: the code starts at 90, decided by the cluster count of this one sector
    let mut s = fat32();
    s[88] = 0xFF; // inside the FAT32 BPB tail, not code
    s[89] = 0xFF;
    s[90] = 0x42;
    let j = out(&run(&["sector", &tmp.file("32", &s)]));
    assert!(
        j.contains("\"fat_boot_code\":{\"kind\":\"Fat32\",\"code_start\":90,\"code_end\":510,\"extent\":[90,90]}"),
        "{j}"
    );
    // a sector that is not a FAT volume boot record gets no new key, whatever else it is
    let mut ntfs = vec![0u8; 512];
    ntfs[..3].copy_from_slice(&[0xEB, 0x3C, 0x90]);
    ntfs[3..11].copy_from_slice(b"NTFS    ");
    ntfs[510] = 0x55;
    ntfs[511] = 0xAA;
    for (name, data) in [("ntfs", ntfs), ("zero", vec![0u8; 512])] {
        let o = run(&["sector", &tmp.file(name, &data)]);
        let s = out(&o);
        assert_eq!(o.status.code(), Some(0), "{name}");
        assert!(!s.contains("fat_boot_code"), "{name}: {s}");
        assert!(s.ends_with("}\n") && !s.ends_with("}}\n"), "{name}: {s}");
        assert!(
            !out(&run(&["sector", "--text", &tmp.file(name, &data)])).contains("FAT volume"),
            "{name}"
        );
    }
    // a FAT sector read from a larger image is read from its first 512 bytes
    let mut big = fat16().to_vec();
    big.resize(3_000_000, 0xAA);
    let o = run(&["sector", &tmp.file("big", &big)]);
    assert!(out(&o).contains("\"kind\":\"Fat16\""), "{}", out(&o));
}

/// A block 0 with the 0xAA55 signature and `(slot, os_type, start, size)` records.
fn mbr_sector(records: &[(usize, u8, u32, u32)]) -> Vec<u8> {
    let mut s = vec![0u8; 512];
    s[510] = 0x55;
    s[511] = 0xAA;
    for &(slot, os, start, size) in records {
        let at = 446 + slot * 16;
        s[at + 4] = os;
        s[at + 8..at + 12].copy_from_slice(&start.to_le_bytes());
        s[at + 12..at + 16].copy_from_slice(&size.to_le_bytes());
    }
    s
}

#[cfg(feature = "mbr-records")]
#[test]
fn sector_reports_a_hybrid_mbr_when_the_feature_is_on() {
    let tmp = Tmp::new("sector-hybrid");
    let mut blk = mbr_sector(&[(0, 0xEE, 1, 100), (1, 0x83, 200, 50), (3, 0x07, 300, 10)]);
    blk[446 + 16] = 0x80; // boot indicator of slot 1
    let path = tmp.file("hybrid", &blk);
    let json = out(&run(&["sector", &path]));
    assert!(
        json.ends_with(
            "\"code_extent\":null,\"hybrid_mbr\":{\"protective_slot\":0,\"others\":[{\"slot\":1,\"os_type\":131,\"boot_indicator\":128,\"starting_lba\":200,\"size_in_lba\":50},{\"slot\":3,\"os_type\":7,\"boot_indicator\":0,\"starting_lba\":300,\"size_in_lba\":10}],\"overlap\":null}}\n"
        ),
        "{json}"
    );
    let text = out(&run(&["sector", "--text", &path]));
    assert!(
        text.ends_with(
            "hybrid MBR: protective record in slot 0, 2 other used record(s), overlap: none found\n  slot 1: type 0x83, start 200, size 50\n  slot 3: type 0x07, start 300, size 10\n"
        ),
        "{text}"
    );
    // the protective record need not be first: its slot is reported, and the others exclude it
    let slot2 = mbr_sector(&[(0, 0x83, 200, 50), (2, 0xEE, 1, 100)]);
    let json = out(&run(&["sector", &tmp.file("slot2", &slot2)]));
    assert!(
        json.contains("\"protective_slot\":2,\"others\":[{\"slot\":0,"),
        "{json}"
    );
    // the first overlapping pair is named
    let ovl = mbr_sector(&[(0, 0xEE, 1, 100), (1, 0x83, 50, 100)]);
    let json = out(&run(&["sector", &tmp.file("overlap", &ovl)]));
    assert!(json.contains("\"overlap\":[0,1]"), "{json}");
    // a protective MBR on its own, and an ordinary MBR, are not reported
    for (name, data) in [
        ("protective", mbr_sector(&[(0, 0xEE, 1, 0xFFFF_FFFF)])),
        ("plain", mbr_sector(&[(0, 0x83, 2048, 100)])),
    ] {
        let json = out(&run(&["sector", &tmp.file(name, &data)]));
        assert!(!json.contains("hybrid_mbr"), "{name}: {json}");
    }
}

#[cfg(not(feature = "mbr-records"))]
#[test]
fn sector_does_not_report_a_hybrid_mbr_without_the_feature() {
    let tmp = Tmp::new("sector-hybrid-off");
    let s = mbr_sector(&[(0, 0xEE, 1, 100), (1, 0x83, 200, 50)]);
    let o = run(&["sector", &tmp.file("hybrid", &s)]);
    assert_eq!(o.status.code(), Some(0));
    assert!(!out(&o).contains("hybrid"), "{}", out(&o));
}

#[test]
fn sector_hostile_sectors_keep_the_output_small() {
    let tmp = Tmp::new("sector-hostile");
    // a FAT-looking sector with every BPB byte at an extreme, and records at their limits
    let mut ff = vec![0xFFu8; 4096];
    ff[510] = 0x55;
    ff[511] = 0xAA;
    let mut recs = mbr_sector(&[(0, 0xEE, u32::MAX, u32::MAX), (1, 0xEE, 0, u32::MAX)]);
    recs.resize(4096, 0);
    let mut f16 = fat16().to_vec();
    f16[510] = 0;
    for (name, data) in [("ff", ff), ("recs", recs), ("badsig", f16)] {
        let o = run(&["sector", &tmp.file(name, &data)]);
        assert_eq!(o.status.code(), Some(0), "{name}");
        assert!(o.stdout.len() < 2048, "{name}: {} bytes", o.stdout.len());
        assert_eq!(out(&o).matches('\n').count(), 1, "{name}");
    }
}
