//! Process-boundary tests: hand-built images (from `docs/sources.md`, no real image, no specification vector exists) are
//! written to a unique temp directory and the built binary is run over them. A real image is never required.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use diskkit_cli::{FileSource, Options, Outcome, Part, Report, inspect};

/// A unique temp directory, removed on drop.
struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!("diskkit-cli-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
    fn write(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let p = self.0.join(name);
        std::fs::write(&p, bytes).unwrap();
        p
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_diskkit-cli"))
        .args(args)
        .output()
        .unwrap()
}

fn json(path: &Path) -> (i32, String) {
    let out = run(&["inspect", "--format", "json", path.to_str().unwrap()]);
    (
        out.status.code().unwrap(),
        String::from_utf8(out.stdout).unwrap(),
    )
}

fn put(buf: &mut [u8], off: usize, bytes: &[u8]) {
    buf[off..off + bytes.len()].copy_from_slice(bytes);
}

/// 64 sectors; one primary record, type 0x83, sectors 8..8+16.
fn mbr_image() -> Vec<u8> {
    let mut img = vec![0u8; 64 * 512];
    let rec = 446;
    put(&mut img, rec + 4, &[0x83]);
    put(&mut img, rec + 8, &8u32.to_le_bytes());
    put(&mut img, rec + 12, &16u32.to_le_bytes());
    put(&mut img, 510, &[0x55, 0xAA]);
    img
}

/// Bit-by-bit CRC-32 (reflected 0xEDB88320, init and final XOR 0xFFFFFFFF), independent of the crate's table.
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

const ESP: [u8; 16] = [
    0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11, 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B,
];

fn gpt_header(img: &mut [u8], my: u64, alt: u64, array_lba: u64, array_crc: u32) {
    let o = usize::try_from(my).unwrap() * 512;
    let b = &mut img[o..o + 512];
    put(b, 0, b"EFI PART");
    put(b, 8, &0x0001_0000u32.to_le_bytes());
    put(b, 12, &92u32.to_le_bytes());
    put(b, 24, &my.to_le_bytes());
    put(b, 32, &alt.to_le_bytes());
    put(b, 40, &34u64.to_le_bytes()); // first usable: 2 + 32 array blocks
    put(b, 48, &44u64.to_le_bytes()); // last usable: 79 - 32 - 1 = 46, kept inside
    put(b, 56, &[0x11; 16]);
    put(b, 72, &array_lba.to_le_bytes());
    put(b, 80, &128u32.to_le_bytes());
    put(b, 84, &128u32.to_le_bytes());
    put(b, 88, &array_crc.to_le_bytes());
    let crc = crc_reference(&b[..92]);
    put(b, 16, &crc.to_le_bytes());
}

/// 80 blocks of 512, protective MBR, primary and backup GPT with one entry (blocks 34..=36, name "Data").
fn gpt_image() -> Vec<u8> {
    let mut img = vec![0u8; 80 * 512];
    put(&mut img, 446 + 4, &[0xEE]);
    put(&mut img, 446 + 8, &1u32.to_le_bytes());
    put(&mut img, 446 + 12, &79u32.to_le_bytes());
    put(&mut img, 510, &[0x55, 0xAA]);
    let mut array = vec![0u8; 128 * 128];
    put(&mut array, 0, &ESP);
    put(&mut array, 16, &[0x22; 16]);
    put(&mut array, 32, &34u64.to_le_bytes());
    put(&mut array, 40, &36u64.to_le_bytes());
    for (i, u) in "Data".encode_utf16().enumerate() {
        put(&mut array, 56 + 2 * i, &u.to_le_bytes());
    }
    let crc = crc_reference(&array);
    put(&mut img, 2 * 512, &array);
    put(&mut img, 47 * 512, &array);
    gpt_header(&mut img, 1, 79, 2, crc);
    gpt_header(&mut img, 79, 1, 47, crc);
    img
}

fn be_entry(img: &mut [u8], lba: usize, map: u32, start: u32, count: u32, name: &str, ty: &str) {
    let o = lba * 512;
    put(img, o, &0x504Du16.to_be_bytes());
    put(img, o + 4, &map.to_be_bytes());
    put(img, o + 8, &start.to_be_bytes());
    put(img, o + 12, &count.to_be_bytes());
    put(img, o + 16, name.as_bytes());
    put(img, o + 48, ty.as_bytes());
}

/// 64 blocks; the map (`Apple_partition_map`), `Apple_HFS` and `Apple_Free`.
fn apm_image() -> Vec<u8> {
    let mut img = vec![0u8; 64 * 512];
    put(&mut img, 0, &0x4552u16.to_be_bytes());
    put(&mut img, 2, &512u16.to_be_bytes());
    put(&mut img, 4, &64u32.to_be_bytes());
    be_entry(&mut img, 1, 3, 1, 3, "Apple", "Apple_partition_map");
    be_entry(&mut img, 2, 3, 4, 20, "Main", "Apple_HFS");
    be_entry(&mut img, 3, 3, 24, 40, "", "Apple_Free");
    img
}

#[test]
fn mbr_json_and_exit_zero() {
    let d = Dir::new("mbr");
    let p = d.write("m.img", &mbr_image());
    let (code, text) = json(&p);
    assert_eq!(code, 0);
    assert_eq!(
        text,
        "{\"kind\":\"mbr\",\"block_size\":512,\"disk_bytes\":32768,\"partitions\":[{\"index\":0,\"offset\":4096,\"len\":8192,\"type\":\"83\",\"name\":null}],\"gpt\":null,\"notes\":[]}\n"
    );
}

#[test]
fn logical_partitions_report_their_type() {
    let mut img = mbr_image();
    // A second primary record: extended (0x05), sectors 32..48, whose one EBR holds a 0x82 partition at +2.
    put(&mut img, 446 + 16 + 4, &[0x05]);
    put(&mut img, 446 + 16 + 8, &32u32.to_le_bytes());
    put(&mut img, 446 + 16 + 12, &16u32.to_le_bytes());
    let ebr = 32 * 512;
    put(&mut img, ebr + 446 + 4, &[0x82]);
    put(&mut img, ebr + 446 + 8, &2u32.to_le_bytes());
    put(&mut img, ebr + 446 + 12, &4u32.to_le_bytes());
    put(&mut img, ebr + 510, &[0x55, 0xAA]);
    let d = Dir::new("logical");
    let p = d.write("l.img", &img);
    let (code, text) = json(&p);
    assert_eq!(code, 0, "{text}");
    assert_eq!(
        text,
        "{\"kind\":\"mbr\",\"block_size\":512,\"disk_bytes\":32768,\"partitions\":[{\"index\":0,\"offset\":4096,\"len\":8192,\"type\":\"83\",\"name\":null},{\"index\":1,\"offset\":16384,\"len\":8192,\"type\":\"05\",\"name\":null},{\"index\":2,\"offset\":17408,\"len\":2048,\"type\":\"82\",\"name\":null}],\"gpt\":null,\"notes\":[]}\n"
    );
}

#[test]
fn gpt_json_and_exit_zero() {
    let d = Dir::new("gpt");
    let p = d.write("g.img", &gpt_image());
    let (code, text) = json(&p);
    assert_eq!(code, 0, "{text}");
    assert_eq!(
        text,
        "{\"kind\":\"gpt\",\"block_size\":512,\"disk_bytes\":40960,\"partitions\":[{\"index\":0,\"offset\":17408,\"len\":1536,\"type\":\"c12a7328-f81f-11d2-ba4b-00a0c93ec93b\",\"name\":\"Data\"}],\"gpt\":{\"used\":\"primary\",\"agree\":true},\"notes\":[]}\n"
    );
}

#[test]
fn gpt_with_a_damaged_primary_uses_the_backup() {
    let mut img = gpt_image();
    img[512 + 40] ^= 1; // FirstUsableLBA: the header CRC no longer matches
    let d = Dir::new("gptb");
    let p = d.write("g.img", &img);
    let (code, text) = json(&p);
    // The probe still sees a header at LBA 1, so the backup is chosen.
    assert_eq!(code, 0, "{text}");
    assert!(text.contains("\"used\":\"backup_only\""), "{text}");
    assert!(text.contains("primary GPT refused"), "{text}");
}

#[test]
fn apm_json_skips_free_and_exit_zero() {
    let d = Dir::new("apm");
    let p = d.write("a.img", &apm_image());
    let (code, text) = json(&p);
    assert_eq!(code, 0, "{text}");
    assert_eq!(
        text,
        "{\"kind\":\"apm\",\"block_size\":512,\"disk_bytes\":32768,\"partitions\":[{\"index\":0,\"offset\":512,\"len\":1536,\"type\":\"Apple_partition_map\",\"name\":\"Apple\"},{\"index\":1,\"offset\":2048,\"len\":10240,\"type\":\"Apple_HFS\",\"name\":\"Main\"}],\"gpt\":null,\"notes\":[]}\n"
    );
}

#[test]
fn table_is_the_default_and_aligned() {
    let d = Dir::new("table");
    let p = d.write("a.img", &apm_image());
    let out = run(&["inspect", p.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(0));
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.starts_with("kind: apm  block size: 512  disk bytes: 32768\n"));
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 4, "{text}");
    assert_eq!(lines[1], "#  offset  length  type                 name");
    assert_eq!(lines[2], "0     512    1536  Apple_partition_map  Apple");
    assert_eq!(lines[3], "1    2048   10240  Apple_HFS            Main");
}

#[test]
fn unrecognised_is_exit_two_and_still_prints() {
    let d = Dir::new("none");
    let p = d.write("z.img", &vec![0u8; 4096]);
    let (code, text) = json(&p);
    assert_eq!(code, 2);
    assert!(text.starts_with("{\"kind\":\"none\",\"block_size\":null,\"disk_bytes\":4096,"));
}

#[test]
fn zero_byte_file_is_exit_two() {
    let d = Dir::new("empty");
    let p = d.write("e.img", &[]);
    let (code, text) = json(&p);
    assert_eq!(code, 2);
    assert!(text.contains("\"disk_bytes\":0"), "{text}");
}

#[test]
fn hostile_apm_map_over_cap_is_exit_three() {
    let mut img = apm_image();
    // Every entry claims a map of a million blocks.
    for lba in 1..=3 {
        put(&mut img, lba * 512 + 4, &1_000_000u32.to_be_bytes());
    }
    let d = Dir::new("hostile");
    let p = d.write("h.img", &img);
    let (code, text) = json(&p);
    assert_eq!(code, 3, "{text}");
    assert!(text.contains("\"partitions\":[]"), "{text}");
    assert!(text.contains("error:"), "{text}");
}

#[test]
fn max_links_zero_refuses_an_extended_chain() {
    let mut img = mbr_image();
    put(&mut img, 446 + 16 + 4, &[0x05]); // an extended record
    put(&mut img, 446 + 16 + 8, &32u32.to_le_bytes());
    put(&mut img, 446 + 16 + 12, &16u32.to_le_bytes());
    let d = Dir::new("links");
    let p = d.write("x.img", &img);
    let out = run(&[
        "inspect",
        "--format",
        "json",
        "--max-links",
        "0",
        p.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(3));
}

#[test]
fn missing_file_and_directory_are_exit_one_with_nothing_on_stdout() {
    let d = Dir::new("missing");
    let gone = d.0.join("nope.img");
    let out = run(&["inspect", gone.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(out.stdout, Vec::<u8>::new());
    let out = run(&["inspect", d.0.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(out.stdout, Vec::<u8>::new());
}

#[test]
fn usage_errors_are_exit_one() {
    for args in [
        &[][..],
        &["inspect"],
        &["inspect", "a", "b"],
        &["inspect", "--format", "xml", "a"],
        &["inspect", "--max-links", "x", "a"],
        &["inspect", "--bogus", "a"],
        &["inspect", "--max-links", "1", "--max-links", "2", "a"],
        &["frobnicate", "a"],
    ] {
        let out = run(args);
        assert_eq!(out.status.code(), Some(1), "{args:?}");
        assert_eq!(out.stdout, Vec::<u8>::new(), "{args:?}");
    }
}

#[test]
fn the_file_is_not_modified() {
    let d = Dir::new("ro");
    let img = gpt_image();
    let p = d.write("g.img", &img);
    let _ = json(&p);
    assert_eq!(std::fs::read(&p).unwrap(), img);
}

#[test]
fn library_inspect_over_a_file_source_matches() {
    let d = Dir::new("lib");
    let p = d.write("m.img", &mbr_image());
    let src = FileSource::open(p.to_str().unwrap()).unwrap();
    let r = inspect(&src, &Options::default());
    assert_eq!(r.outcome, Outcome::Ok);
    assert_eq!(r.partitions.len(), 1);
}

#[test]
fn json_escapes_and_the_table_sanitises_names() {
    let r = Report {
        outcome: Outcome::Ok,
        kind: "apm",
        block_size: Some(512),
        disk_bytes: 1,
        partitions: vec![Part {
            offset: 0,
            len: 1,
            kind: Some("a\"b\\c\u{1}".into()),
            name: Some(format!("x\u{1b}[31m{}", "y".repeat(200))),
        }],
        gpt: None,
        notes: vec![],
    };
    assert!(r.render_json().contains("\"type\":\"a\\\"b\\\\c\\u0001\""));
    let t = r.render_table();
    assert!(!t.contains('\u{1b}'));
    let name = t.lines().nth(2).unwrap().rsplit("  ").next().unwrap();
    assert_eq!(name.chars().count(), 64);
    assert!(name.ends_with('~'));
}

#[test]
fn the_table_replaces_bidirectional_and_separator_characters() {
    // A name can carry these to reorder or split the row around it; none is a control character.
    let spoof = [
        '\u{200E}', '\u{200F}', '\u{061C}', '\u{202A}', '\u{202B}', '\u{202C}', '\u{202D}',
        '\u{202E}', '\u{2066}', '\u{2067}', '\u{2068}', '\u{2069}', '\u{2028}', '\u{2029}',
    ];
    for c in spoof {
        let r = Report {
            outcome: Outcome::Ok,
            kind: "apm",
            block_size: Some(512),
            disk_bytes: 1,
            partitions: vec![Part {
                offset: 0,
                len: 1,
                kind: Some(format!("t{c}t")),
                name: Some(format!("a{c}b")),
            }],
            gpt: None,
            notes: vec![format!("n{c}n")],
        };
        let t = r.render_table();
        assert!(!t.contains(c), "U+{:04X} survived: {t:?}", c as u32);
        assert!(
            t.contains("a?b") && t.contains("t?t") && t.contains("n?n"),
            "{t:?}"
        );
    }
    // Ordinary non-ASCII text is kept.
    let r = Report {
        outcome: Outcome::Ok,
        kind: "apm",
        block_size: Some(512),
        disk_bytes: 1,
        partitions: vec![Part {
            offset: 0,
            len: 1,
            kind: None,
            name: Some("Dätenträger \u{05D0}".into()),
        }],
        gpt: None,
        notes: vec![],
    };
    assert!(r.render_table().contains("Dätenträger \u{05D0}"));
}

/// Every character the table replaces, plus an ordinary non-ASCII one that must stay as it is.
const SPOOF: [char; 14] = [
    '\u{200E}', '\u{200F}', '\u{061C}', '\u{202A}', '\u{202B}', '\u{202C}', '\u{202D}', '\u{202E}',
    '\u{2066}', '\u{2067}', '\u{2068}', '\u{2069}', '\u{2028}', '\u{2029}',
];

fn apm_report(kind: String, name: String, note: String) -> Report {
    Report {
        outcome: Outcome::Ok,
        kind: "apm",
        block_size: Some(512),
        disk_bytes: 1,
        partitions: vec![Part {
            offset: 0,
            len: 1,
            kind: Some(kind),
            name: Some(name),
        }],
        gpt: None,
        notes: vec![note],
    }
}

#[test]
fn json_escapes_bidirectional_and_separator_characters() {
    for c in SPOOF {
        let j = apm_report(format!("t{c}t"), format!("a{c}b"), format!("n{c}n")).render_json();
        assert!(!j.contains(c), "U+{:04X} survived: {j:?}", c as u32);
        let esc = format!("\\u{:04x}", c as u32);
        for (before, after) in [("t", "t"), ("a", "b"), ("n", "n")] {
            assert!(
                j.contains(&format!("{before}{esc}{after}")),
                "U+{:04X}: {j:?}",
                c as u32
            );
        }
    }
    // Ordinary non-ASCII text is kept unescaped.
    let j = apm_report("t".into(), "Dätenträger \u{05D0}".into(), "n".into()).render_json();
    assert!(j.contains("Dätenträger \u{05D0}"), "{j:?}");
}

/// Hands the JSON of a report holding every spoofing character to Python's `json` module and checks that it parses
/// and gives the characters back. Skipped (returns at once) when no `python3` or `python` runs.
#[test]
fn escaped_json_parses_in_python_and_round_trips() {
    let all: String = SPOOF.iter().collect();
    let j = apm_report(all.clone(), format!("x{all}\"\\\u{1}y"), all.clone()).render_json();
    let code = "import json, sys\n\
        d = json.loads(sys.stdin.buffer.read().decode('utf-8'))\n\
        want = sys.argv[1]\n\
        p = d['partitions'][0]\n\
        assert p['type'] == want, p\n\
        assert p['name'] == 'x' + want + '\"\\\\\\x01y', p\n\
        assert d['notes'] == [want], d\n";
    for exe in ["python3", "python"] {
        let Ok(mut child) = Command::new(exe)
            .args(["-I", "-c", code, &all])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .spawn()
        else {
            continue;
        };
        std::io::Write::write_all(&mut child.stdin.take().unwrap(), j.as_bytes()).unwrap();
        let out = child.wait_with_output().unwrap();
        // A Windows `python` stub that only opens the store exits non-zero without a traceback: try the next name.
        if !out.status.success() && !String::from_utf8_lossy(&out.stderr).contains("Traceback") {
            continue;
        }
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        return;
    }
}

/// `blocks` blocks of `bs` bytes; one primary record, type 0x83, blocks 8..24; one extended record (type 0x05) at
/// blocks 32..48 whose one EBR holds a 0x82 partition at +2, 4 blocks. Hand-built from `docs/sources.md`, not a capture.
fn mbr_image_with_block_size(bs: usize) -> Vec<u8> {
    let mut img = vec![0u8; 64 * bs];
    put(&mut img, 446 + 4, &[0x83]);
    put(&mut img, 446 + 8, &8u32.to_le_bytes());
    put(&mut img, 446 + 12, &16u32.to_le_bytes());
    put(&mut img, 446 + 16 + 4, &[0x05]);
    put(&mut img, 446 + 16 + 8, &32u32.to_le_bytes());
    put(&mut img, 446 + 16 + 12, &16u32.to_le_bytes());
    put(&mut img, 510, &[0x55, 0xAA]);
    let ebr = 32 * bs;
    put(&mut img, ebr + 446 + 4, &[0x82]);
    put(&mut img, ebr + 446 + 8, &2u32.to_le_bytes());
    put(&mut img, ebr + 446 + 12, &4u32.to_le_bytes());
    put(&mut img, ebr + 510, &[0x55, 0xAA]);
    img
}

#[test]
fn block_size_flag_reads_an_mbr_in_4096_byte_blocks() {
    let d = Dir::new("bs4096");
    let p = d.write("m4k.img", &mbr_image_with_block_size(4096));
    let path = p.to_str().unwrap();
    let out = run(&["inspect", "--format", "json", "--block-size", "4096", path]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(
        String::from_utf8(out.stdout).unwrap(),
        "{\"kind\":\"mbr\",\"block_size\":4096,\"disk_bytes\":262144,\"partitions\":[{\"index\":0,\"offset\":32768,\"len\":65536,\"type\":\"83\",\"name\":null},{\"index\":1,\"offset\":131072,\"len\":65536,\"type\":\"05\",\"name\":null},{\"index\":2,\"offset\":139264,\"len\":16384,\"type\":\"82\",\"name\":null}],\"gpt\":null,\"notes\":[]}\n"
    );
    // The default is unchanged: the same file read in 512-byte blocks finds no EBR at 32 * 512 and is refused.
    let (code, text) = json(&p);
    assert_eq!(code, 3, "{text}");
    // 512 given explicitly is the default.
    let out = run(&["inspect", "--format", "json", "--block-size", "512", path]);
    assert_eq!(out.status.code(), Some(3));
}

#[test]
fn block_size_flag_is_validated() {
    let d = Dir::new("bsflag");
    let p = d.write("m.img", &mbr_image());
    let path = p.to_str().unwrap();
    for args in [
        &["inspect", "--block-size", "1024", path][..],
        &["inspect", "--block-size", "x", path],
        &["inspect", "--block-size"],
        &[
            "inspect",
            "--block-size",
            "512",
            "--block-size",
            "512",
            path,
        ],
    ] {
        let out = run(args);
        assert_eq!(out.status.code(), Some(1), "{args:?}");
        assert_eq!(out.stdout, Vec::<u8>::new(), "{args:?}");
    }
    // The flag does not disturb a 512-byte MBR, and the library's option is checked as well.
    let out = run(&["inspect", "--block-size", "512", path]);
    assert_eq!(out.status.code(), Some(0));
    let src = FileSource::open(path).unwrap();
    let r = inspect(
        &src,
        &Options {
            mbr_block_size: 1024,
            ..Options::default()
        },
    );
    assert_eq!(r.outcome, Outcome::Refused);
}

#[test]
fn overlapping_logical_partitions_are_exit_three() {
    // Extended 0x05 at blocks 32..48 whose EBR (block 32) holds a logical starting on the EBR itself.
    let mut img = mbr_image();
    put(&mut img, 446 + 16 + 4, &[0x05]);
    put(&mut img, 446 + 16 + 8, &32u32.to_le_bytes());
    put(&mut img, 446 + 16 + 12, &16u32.to_le_bytes());
    let ebr = 32 * 512;
    put(&mut img, ebr + 446 + 4, &[0x82]);
    put(&mut img, ebr + 446 + 8, &0u32.to_le_bytes());
    put(&mut img, ebr + 446 + 12, &4u32.to_le_bytes());
    put(&mut img, ebr + 510, &[0x55, 0xAA]);
    let d = Dir::new("ebrcover");
    let p = d.write("o.img", &img);
    let (code, text) = json(&p);
    assert_eq!(code, 3, "{text}");
    assert!(text.contains("covers an EBR"), "{text}");
}

#[test]
fn more_than_the_cap_of_partitions_is_truncated() {
    // 2000 APM entries would exceed the default map cap of 4096 blocks only at 4097; use 1100 entries.
    let n = 1100usize;
    let mut img = vec![0u8; (2 * n + 4) * 512];
    for i in 0..n {
        be_entry(
            &mut img,
            1 + i,
            u32::try_from(n).unwrap(),
            u32::try_from(n + 2 + i).unwrap(),
            1,
            "p",
            "Apple_HFS",
        );
    }
    let d = Dir::new("trunc");
    let p = d.write("t.img", &img);
    let (code, text) = json(&p);
    assert_eq!(code, 0);
    assert_eq!(text.matches("\"index\":").count(), 1024);
    assert!(text.contains("\"truncated\""));
}
