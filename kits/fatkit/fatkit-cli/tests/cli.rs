//! Runs the built `fatkit-cli` binary as a user would, on a small FAT12 volume written here from the field tables
//! of `docs/sources.md` (S2, S5, S13, S20, S24, S26) and on bad input. Nothing from a real image is used.
//!
//! The partition tests (`fat.cli.image`) put that volume on hand-built disks. The MBR fields are Table 5.2, the GPT
//! header Table 5.5 and the GPT entry Table 5.6 of UEFI 2.10 as `diskkit`'s `docs/sources.md` records them (and as its
//! `tests/common/mod.rs` builds them); the extended boot record is its "Extended partitions" paragraph. The VHDX
//! writer is `common/vhdx.rs`. `tools/make_vhdx_fixture.ps1` makes independent images for the env-gated test.

#![allow(clippy::cast_possible_truncation)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use diskkit::Guid;
use diskkit::crc::crc32;

#[path = "common/vhdx.rs"]
mod vhdx;

const BPS: usize = 512;

fn set_fat12(v: &mut [u8], n: usize, val: u16) {
    for fat in [BPS, 2 * BPS] {
        let off = fat + n + n / 2;
        let old = u16::from_le_bytes([v[off], v[off + 1]]);
        let new = if n % 2 == 1 {
            (old & 0x000F) | (val << 4)
        } else {
            (old & 0xF000) | (val & 0x0FFF)
        };
        v[off..off + 2].copy_from_slice(&new.to_le_bytes());
    }
}

fn short(name: &[u8; 11], attr: u8, cluster: u16, size: u32) -> [u8; 32] {
    let mut e = [0u8; 32];
    e[..11].copy_from_slice(name);
    e[11] = attr;
    e[22..24].copy_from_slice(&0x6000u16.to_le_bytes()); // 12:00:00
    e[24..26].copy_from_slice(&0x5A21u16.to_le_bytes()); // 2025-01-01
    e[26..28].copy_from_slice(&cluster.to_le_bytes());
    e[28..32].copy_from_slice(&size.to_le_bytes());
    e
}

/// Long-name entries for a name of at most 13 units, S24 and S26.
fn long_entry(name: &str, short: &[u8; 11]) -> [u8; 32] {
    let mut units: Vec<u16> = name.encode_utf16().collect();
    assert!(units.len() <= 13);
    if units.len() < 13 {
        units.push(0);
    }
    units.resize(13, 0xFFFF);
    let mut sum = 0u8;
    for b in short {
        sum = (if sum & 1 == 1 { 0x80u8 } else { 0u8 })
            .wrapping_add(sum >> 1)
            .wrapping_add(*b);
    }
    let mut e = [0u8; 32];
    e[0] = 0x41;
    e[11] = 0x0F;
    e[13] = sum;
    for (i, u) in units.iter().enumerate() {
        let off = match i {
            0..=4 => 1 + 2 * i,
            5..=10 => 14 + 2 * (i - 5),
            _ => 28 + 2 * (i - 11),
        };
        e[off..off + 2].copy_from_slice(&u.to_le_bytes());
    }
    e
}

/// 100 sectors: boot, FAT, FAT, root (16 entries), data from cluster 2.
/// Root: `HELLO.TXT` (cluster 2, `hello`), `CON.TXT` (cluster 5, `device`), directory `SUB` (cluster 3).
/// `SUB`: `.`, `..`, `long name.txt` (cluster 4, `inner file!`), long name over a short alias `ALONGN~1.TXT`.
fn tiny_volume() -> Vec<u8> {
    let mut v = vec![0u8; 100 * BPS];
    v[0] = 0xEB;
    v[2] = 0x90;
    v[11..13].copy_from_slice(&512u16.to_le_bytes());
    v[13] = 1;
    v[14..16].copy_from_slice(&1u16.to_le_bytes());
    v[16] = 2;
    v[17..19].copy_from_slice(&16u16.to_le_bytes());
    v[19..21].copy_from_slice(&100u16.to_le_bytes());
    v[21] = 0xF8;
    v[22..24].copy_from_slice(&1u16.to_le_bytes());
    v[38] = 0x29;
    v[39..43].copy_from_slice(&0x1234_5678u32.to_le_bytes());
    v[43..54].copy_from_slice(b"TINY       ");
    v[54..62].copy_from_slice(b"FAT12   ");
    v[510] = 0x55;
    v[511] = 0xAA;
    for fat in [BPS, 2 * BPS] {
        v[fat..fat + 3].copy_from_slice(&[0xF8, 0xFF, 0xFF]);
    }
    for n in 2..=5 {
        set_fat12(&mut v, n, 0xFFF);
    }
    let root = 3 * BPS;
    let entries = [
        short(b"HELLO   TXT", 0x20, 2, 5),
        short(b"CON     TXT", 0x20, 5, 6),
        short(b"SUB        ", 0x10, 3, 0),
        short(b"TINY       ", 0x08, 0, 0), // the volume label entry
    ];
    for (i, e) in entries.iter().enumerate() {
        v[root + 32 * i..root + 32 * (i + 1)].copy_from_slice(e);
    }
    let sub = 5 * BPS; // cluster 3
    let alias = b"ALONGN~1TXT";
    let ents: Vec<[u8; 32]> = vec![
        short(b".          ", 0x10, 3, 0),
        short(b"..         ", 0x10, 0, 0),
        long_entry("long name.txt", alias), // exactly 13 units: no terminator, no padding (S27)
        short(alias, 0x20, 4, 11),
    ];
    for (i, e) in ents.iter().enumerate() {
        v[sub + 32 * i..sub + 32 * (i + 1)].copy_from_slice(e);
    }
    v[4 * BPS..4 * BPS + 5].copy_from_slice(b"hello");
    v[6 * BPS..6 * BPS + 11].copy_from_slice(b"inner file!");
    v[7 * BPS..7 * BPS + 6].copy_from_slice(b"device");
    v
}

struct Img(PathBuf);

impl Img {
    fn new(tag: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("fatkit-cli-{}-{tag}.img", std::process::id()));
        std::fs::write(&path, tiny_volume()).unwrap();
        Self(path)
    }

    fn path(&self) -> &str {
        self.0.to_str().unwrap()
    }
}

impl Drop for Img {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_fatkit-cli"))
        .args(args)
        .output()
        .unwrap()
}

fn text(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn scratch(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("fatkit-cli-out-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

#[test]
fn info_and_ls_show_the_volume_and_long_names() {
    let img = Img::new("ls");
    let out = run(&["info", img.path()]);
    assert!(out.status.success());
    let t = text(&out);
    assert!(
        t.contains("Fat12") && t.contains("12345678") && t.contains("TINY"),
        "{t}"
    );
    let j = text(&run(&["info", "--json", img.path()]));
    assert!(
        j.contains("\"type\": \"Fat12\"") && j.contains("\"serial\": \"12345678\""),
        "{j}"
    );

    let t = text(&run(&["ls", img.path()]));
    assert!(
        t.contains("HELLO.TXT") && t.contains("CON.TXT") && t.contains("SUB"),
        "{t}"
    );
    assert!(
        !t.contains("TINY") && t.lines().count() == 3,
        "the label is not a file: {t}"
    );
    assert!(
        t.lines().any(|l| l.starts_with("d ") && l.contains("SUB")),
        "{t}"
    );
    assert!(
        t.lines().any(|l| l.starts_with("- ")
            && l.contains("HELLO.TXT")
            && l.contains("2025-01-01 12:00:00")),
        "{t}"
    );

    // the long name is shown, with its short alias beside it
    let t = text(&run(&["ls", img.path(), "/sub"]));
    assert!(
        t.contains("long name.txt") && t.contains("[ALONGN~1.TXT]"),
        "{t}"
    );
    assert!(
        !t.contains(". ") || !t.lines().any(|l| l.ends_with(" .")),
        "`.` and `..` are not listed: {t}"
    );

    let j = text(&run(&["ls", "--json", img.path(), "sub"]));
    assert!(j.starts_with('[') && j.trim_end().ends_with(']'), "{j}");
    assert!(
        j.contains("\"name\": \"long name.txt\"") && j.contains("\"short_name\": \"ALONGN~1.TXT\""),
        "{j}"
    );
    assert!(
        j.contains("\"has_long_name\": true")
            && j.contains("\"type\": \"file\"")
            && j.contains("\"size\": 11"),
        "{j}"
    );

    let t = text(&run(&["ls", "-r", img.path()]));
    assert!(t.contains("SUB/long name.txt"), "{t}");
    let j = text(&run(&["ls", "-r", "--json", img.path()]));
    assert!(j.contains("\"path\": \"SUB/long name.txt\""), "{j}");
}

#[test]
fn stat_reports_everything_the_volume_records() {
    let img = Img::new("stat");
    let t = text(&run(&["stat", img.path(), "sub/LONG name.TXT"]));
    for want in [
        "long name.txt",
        "ALONGN~1.TXT",
        "long name       yes",
        "size            11",
        "first cluster   4",
        "2025-01-01T12:00:00",
        "chain clusters  1",
    ] {
        assert!(t.contains(want), "missing {want:?} in {t}");
    }
    let j = text(&run(&["stat", "--json", img.path(), "hello.txt"]));
    assert!(
        j.contains("\"size\": 5")
            && j.contains("\"chain_clusters\": 1")
            && j.contains("\"size_exceeds_chain\": false"),
        "{j}"
    );
    assert!(
        j.trim_end().ends_with('}') && j.matches('{').count() == 1,
        "{j}"
    );
    let t = text(&run(&["stat", img.path(), "sub"]));
    assert!(t.contains("directory"), "{t}");
    assert!(text(&run(&["stat", img.path(), "/"])).contains("root"));
}

#[test]
fn cat_writes_the_file_and_respects_the_cap() {
    let img = Img::new("cat");
    let out = run(&["cat", img.path(), "hello.txt"]);
    assert!(out.status.success());
    assert_eq!(out.stdout, b"hello");
    assert_eq!(
        run(&["cat", img.path(), "sub/LONG NAME.TXT"]).stdout,
        b"inner file!"
    );
    // the cap is checked before a byte is written, and can be raised explicitly
    let out = run(&["cat", "--max-bytes", "4", img.path(), "hello.txt"]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(out.stdout.len(), 0);
    assert!(String::from_utf8_lossy(&out.stderr).contains("--max-bytes"));
    assert_eq!(
        run(&["cat", "--max-bytes", "5", img.path(), "hello.txt"]).stdout,
        b"hello"
    );
    assert_eq!(
        run(&["cat", "--max-bytes", "1K", img.path(), "hello.txt"]).stdout,
        b"hello"
    );
    // a directory is not a file
    assert_eq!(run(&["cat", img.path(), "sub"]).status.code(), Some(1));
}

#[test]
fn extract_copies_files_and_trees_without_overwriting() {
    let img = Img::new("extract");
    let dir = scratch("tree");
    let out = run(&["extract", img.path(), "/", dir.to_str().unwrap()]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(std::fs::read(dir.join("HELLO.TXT")).unwrap(), b"hello");
    assert_eq!(
        std::fs::read(dir.join("SUB").join("long name.txt")).unwrap(),
        b"inner file!"
    );
    // a device name on the volume becomes an ordinary file here
    assert_eq!(std::fs::read(dir.join("_CON.TXT")).unwrap(), b"device");
    // extracting again onto the same place is refused, and nothing is touched
    let again = run(&["extract", img.path(), "/", dir.to_str().unwrap()]);
    assert_eq!(again.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&again.stderr).contains("never overwrites"));
    std::fs::remove_dir_all(&dir).unwrap();

    // one file, and a subdirectory
    let file = scratch("file");
    assert!(
        run(&["extract", img.path(), "hello.txt", file.to_str().unwrap()])
            .status
            .success()
    );
    assert_eq!(std::fs::read(&file).unwrap(), b"hello");
    std::fs::remove_file(&file).unwrap();
    let sub = scratch("sub");
    assert!(
        run(&["extract", img.path(), "sub", sub.to_str().unwrap()])
            .status
            .success()
    );
    assert_eq!(
        std::fs::read(sub.join("long name.txt")).unwrap(),
        b"inner file!"
    );
    std::fs::remove_dir_all(&sub).unwrap();
}

#[test]
fn extract_checks_the_cap_before_writing_anything() {
    let img = Img::new("cap");
    let dir = scratch("capped");
    // the whole volume holds 5 + 6 + 11 = 22 bytes of files
    let out = run(&[
        "extract",
        "--max-bytes",
        "21",
        img.path(),
        "/",
        dir.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("--max-bytes"));
    assert!(
        !Path::new(&dir).exists(),
        "nothing may be created when the cap refuses"
    );
    let out = run(&[
        "extract",
        "--max-bytes",
        "22",
        img.path(),
        "/",
        dir.to_str().unwrap(),
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    std::fs::remove_dir_all(&dir).unwrap();
    let file = scratch("capfile");
    let out = run(&[
        "extract",
        "--max-bytes",
        "4",
        img.path(),
        "hello.txt",
        file.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1));
    assert!(!file.exists());
}

#[test]
fn a_window_inside_a_larger_file_works() {
    let img = Img::new("window");
    let mut padded = vec![0xEEu8; 1000];
    padded.extend(tiny_volume());
    std::fs::write(&img.0, padded).unwrap();
    let out = run(&["--offset", "1000", "cat", img.path(), "/HELLO.TXT"]);
    assert_eq!(out.stdout, b"hello");
    let out = run(&["--offset", "1K", "--length", "20K", "info", img.path()]);
    assert_eq!(out.status.code(), Some(1)); // 1000 is not 1024: the window starts in the wrong place
}

#[test]
fn bad_input_fails_with_a_message_and_status_1() {
    let img = Img::new("bad");
    let path = img.path();
    for args in [
        vec![],
        vec!["ls"],
        vec!["frobnicate", path],
        vec!["cat", path],
        vec!["stat", path],
        vec!["extract", path, "hello.txt"],
        vec!["cat", path, "missing.txt"],
        vec!["ls", path, "missing"],
        vec!["ls", path, "hello.txt"],
        vec!["stat", path, "missing"],
        vec!["info", "no-such-file.img"],
        vec!["--offset", "x", "info", path],
        vec!["--bogus", "info", path],
        vec![
            "--max-bytes",
            "99999999999999999999",
            "cat",
            path,
            "hello.txt",
        ],
        vec!["cat", path, "sub/../hello.txt"],
    ] {
        let out = run(&args);
        assert_eq!(out.status.code(), Some(1), "{args:?}");
        assert!(!out.stderr.is_empty(), "{args:?}");
        assert!(out.stdout.is_empty(), "{args:?}");
    }
    for (flag, value) in [("--offset", "999999999"), ("--length", "999999999")] {
        let out = run(&[flag, value, "info", path]);
        assert_eq!(out.status.code(), Some(1), "{flag}");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("past the end"),
            "{flag}"
        );
    }
    std::fs::write(&img.0, vec![0u8; 4096]).unwrap();
    let out = run(&["info", path]);
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("not a FAT volume"));
}

/// Env-gated: extracts the dosfstools-made volumes of `tools/make_fixtures.ps1` (`FATKIT_FIXTURE_DIR`) and compares
/// every file with the generator's content and the manifest.
#[test]
fn extract_reproduces_volumes_made_by_dosfstools() {
    let Some(dir) = std::env::var_os("FATKIT_FIXTURE_DIR") else {
        return;
    };
    let dir = PathBuf::from(dir);
    for name in ["fat12", "fat16", "fat32"] {
        let manifest = std::fs::read_to_string(dir.join(format!("{name}.manifest"))).unwrap();
        let out = scratch(&format!("fx-{name}"));
        let image = dir.join(format!("{name}.img"));
        let r = run(&[
            "extract",
            "--max-bytes",
            "100M",
            image.to_str().unwrap(),
            "/",
            out.to_str().unwrap(),
        ]);
        assert!(
            r.status.success(),
            "{name}: {}",
            String::from_utf8_lossy(&r.stderr)
        );
        let mut files = 0;
        for line in manifest.lines() {
            let f: Vec<&str> = line.split('\t').collect();
            let path = out.join(f[1]);
            if f[0] == "D" {
                assert!(path.is_dir(), "{name}: {}", f[1]);
            } else {
                let (size, seed): (usize, usize) = (f[2].parse().unwrap(), f[3].parse().unwrap());
                let got = std::fs::read(&path).unwrap_or_else(|e| panic!("{name}: {}: {e}", f[1]));
                let want: Vec<u8> = (0..size).map(|i| (i * 7 + seed + i / 251) as u8).collect();
                assert!(got == want, "{name}: {} content", f[1]);
                files += 1;
            }
        }
        eprintln!("{name}: {files} files extracted and compared");
        std::fs::remove_dir_all(&out).unwrap();
    }
}

/// Two names that become the same name after cleaning must not overwrite one another.
#[test]
fn extract_refuses_names_that_collide_after_cleaning() {
    let mut v = tiny_volume();
    let root = 3 * BPS;
    // replace the three root entries with long names `a:b.txt` and `a_b.txt` (two short aliases, one file each)
    for b in &mut v[root..root + 6 * 32] {
        *b = 0;
    }
    let entries = [
        long_entry("a:b.txt", b"A_B~1   TXT"),
        short(b"A_B~1   TXT", 0x20, 2, 5),
        long_entry("a_b.txt", b"A_B~2   TXT"),
        short(b"A_B~2   TXT", 0x20, 5, 6),
    ];
    for (i, e) in entries.iter().enumerate() {
        v[root + 32 * i..root + 32 * (i + 1)].copy_from_slice(e);
    }
    let img = std::env::temp_dir().join(format!("fatkit-cli-{}-collide.img", std::process::id()));
    std::fs::write(&img, v).unwrap();
    let dir = scratch("collide");
    let out = run(&["extract", img.to_str().unwrap(), "/", dir.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("already exists"));
    // the first file is what was written, whole, and not replaced by the second
    assert_eq!(std::fs::read(dir.join("a_b.txt")).unwrap(), b"hello");
    std::fs::remove_dir_all(&dir).unwrap();
    std::fs::remove_file(&img).unwrap();
}

/// Whatever the volume holds, the tool exits 0 or 1: never a panic (101) and never a signal.
#[test]
fn hostile_volumes_never_make_the_tool_panic() {
    let base = tiny_volume();
    let regions: [(usize, usize); 3] = [(0, 64), (BPS, BPS + 16), (3 * BPS, 3 * BPS + 224)];
    let mut n = 0u32;
    for (lo, hi) in regions {
        for at in lo..hi {
            for v in [0x00u8, 0xFF] {
                let mut bytes = base.clone();
                bytes[at] = v;
                let img = std::env::temp_dir()
                    .join(format!("fatkit-cli-{}-hostile.img", std::process::id()));
                std::fs::write(&img, &bytes).unwrap();
                let p = img.to_str().unwrap();
                let out = run(&["ls", "-r", "--json", p]);
                assert!(
                    matches!(out.status.code(), Some(0 | 1)),
                    "byte {at} = {v:#x}: {:?}",
                    out.status
                );
                n += 1;
                if n % 5 == 0 {
                    let dest = scratch("hostile");
                    let out = run(&["extract", p, "/", dest.to_str().unwrap()]);
                    assert!(
                        matches!(out.status.code(), Some(0 | 1)),
                        "extract byte {at} = {v:#x}"
                    );
                    let _ = std::fs::remove_dir_all(&dest);
                }
                std::fs::remove_file(&img).unwrap();
            }
        }
    }
}

// --- partitions of a disk image (fat.cli.image) ---

/// A second volume that can be told from the first: `HELLO.TXT` says `HELLO`.
fn other_volume() -> Vec<u8> {
    let mut v = tiny_volume();
    v[4 * BPS..4 * BPS + 5].copy_from_slice(b"HELLO");
    v
}

fn put(disk: &mut [u8], at: usize, bytes: &[u8]) {
    disk[at..at + bytes.len()].copy_from_slice(bytes);
}

/// Record `slot` of the boot record in the 512-byte sector at `at`: `OSType` +4, `StartingLBA` +8, `SizeInLBA` +12.
fn mbr_record(disk: &mut [u8], at: usize, slot: usize, os_type: u8, start: u32, size: u32) {
    let r = at + 446 + 16 * slot;
    disk[r + 4] = os_type;
    put(disk, r + 8, &start.to_le_bytes());
    put(disk, r + 12, &size.to_le_bytes());
    put(disk, at + 510, &[0x55, 0xAA]);
}

/// 400 sectors. 1: the volume at sector 10. 2: 10 sectors of zeros. 3: an extended partition at sector 140 whose one
/// logical partition (number 5) holds the other volume at sector 141.
fn mbr_disk() -> Vec<u8> {
    let mut d = vec![0u8; 400 * BPS];
    mbr_record(&mut d, 0, 0, 0x01, 10, 100);
    mbr_record(&mut d, 0, 1, 0x83, 120, 10);
    mbr_record(&mut d, 0, 2, 0x05, 140, 200);
    mbr_record(&mut d, 140 * BPS, 0, 0x01, 1, 100);
    put(&mut d, 10 * BPS, &tiny_volume());
    put(&mut d, 141 * BPS, &other_volume());
    d
}

/// Recompute the entry-array and header checksums of the GPT header at block `header` (`bs`-byte blocks).
fn seal_gpt(d: &mut [u8], bs: usize, header: usize) {
    let h = header * bs;
    let array_at = u64::from_le_bytes(d[h + 72..h + 80].try_into().unwrap()) as usize * bs;
    let array = crc32(&d[array_at..array_at + 128 * 128]);
    put(d, h + 88, &array.to_le_bytes());
    put(d, h + 16, &[0; 4]);
    let crc = crc32(&d[h..h + 92]);
    put(d, h + 16, &crc.to_le_bytes());
}

/// A GPT disk of `blocks` blocks of `bs` bytes, with the protective MBR and both copies. Partitions, each `len`
/// blocks: 1 the volume, 2 the other volume, 3 zeros.
fn gpt_disk(bs: usize, blocks: u64) -> Vec<u8> {
    let mut d = vec![0u8; blocks as usize * bs];
    let array_blocks = (128 * 128 / bs) as u64;
    mbr_record(&mut d, 0, 0, 0xEE, 1, (blocks - 1) as u32);
    let len = (100 * BPS).div_ceil(bs) as u64;
    let first = 40;
    // the EFI System Partition type, Table 5.7
    let kind = Guid::from_fields(
        0xC12A_7328,
        0xF81F,
        0x11D2,
        [0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B],
    );
    let mut array = vec![0u8; 128 * 128];
    for (i, name) in ["EFI system", "other", ""].iter().enumerate() {
        let e = 128 * i;
        let start = first + len * i as u64;
        put(&mut array, e, kind.as_bytes());
        put(&mut array, e + 16, &[i as u8 + 1; 16]);
        put(&mut array, e + 32, &start.to_le_bytes());
        put(&mut array, e + 40, &(start + len - 1).to_le_bytes());
        let units: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
        put(&mut array, e + 56, &units);
    }
    put(&mut d, first as usize * bs, &tiny_volume());
    put(&mut d, (first + len) as usize * bs, &other_volume());
    let last = blocks - 1;
    for (at, other, entries) in [(1, last, 2), (last, 1, last - array_blocks)] {
        let h = at as usize * bs;
        put(&mut d, h, b"EFI PART");
        put(&mut d, h + 8, &0x0001_0000u32.to_le_bytes());
        put(&mut d, h + 12, &92u32.to_le_bytes());
        put(&mut d, h + 24, &at.to_le_bytes());
        put(&mut d, h + 32, &other.to_le_bytes());
        put(&mut d, h + 40, &(2 + array_blocks).to_le_bytes());
        put(&mut d, h + 48, &(last - array_blocks - 1).to_le_bytes());
        put(&mut d, h + 56, &[0xA5; 16]);
        put(&mut d, h + 72, &entries.to_le_bytes());
        put(&mut d, h + 80, &128u32.to_le_bytes());
        put(&mut d, h + 84, &128u32.to_le_bytes());
        put(&mut d, entries as usize * bs, &array);
        seal_gpt(&mut d, bs, at as usize);
    }
    d
}

/// The disk in the first block of a 1 MiB VHDX with `lss`-byte logical sectors.
fn vhdx_of(disk: &[u8], lss: u32) -> vhdx::ImageBuilder {
    let mut b = vhdx::ImageBuilder::new(vhdx::MB, 1 << 20, lss);
    b.present_block(0, |i| disk.get(i).copied().unwrap_or(0));
    b
}

fn image_of(tag: &str, bytes: &[u8]) -> Img {
    let img = Img::new(tag);
    std::fs::write(&img.0, bytes).unwrap();
    img
}

fn ok(args: &[&str]) -> String {
    let out = run(args);
    assert!(
        out.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    text(&out)
}

/// Exit status 1, nothing on standard output, and `want` in the message.
fn refused(args: &[&str], want: &str) {
    let out = run(args);
    let message = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{args:?}: {message}");
    assert!(out.stdout.is_empty(), "{args:?}");
    assert!(message.contains(want), "{args:?}: {message}");
}

#[test]
fn partitions_lists_an_mbr_and_partition_n_opens_one() {
    let bytes = mbr_disk();
    let img = image_of("mbr", &bytes);
    let p = img.path();
    assert_eq!(
        ok(&["partitions", "--json", p]).trim_end(),
        "{\"table\": \"mbr\", \"block_size\": 512, \"partitions\": [\
         {\"number\": 1, \"offset\": 5120, \"length\": 51200, \"type\": \"0x01\", \"name\": null, \"extended\": false},\n \
         {\"number\": 2, \"offset\": 61440, \"length\": 5120, \"type\": \"0x83\", \"name\": null, \"extended\": false},\n \
         {\"number\": 3, \"offset\": 71680, \"length\": 102400, \"type\": \"0x05\", \"name\": null, \"extended\": true},\n \
         {\"number\": 5, \"offset\": 72192, \"length\": 51200, \"type\": null, \"name\": null, \"extended\": false}]}"
    );
    let t = ok(&["partitions", p]);
    assert!(t.starts_with("table mbr, 512-byte blocks"), "{t}");
    assert!(
        t.lines()
            .any(|l| l.contains("72192") && l.contains("logical"))
            && t.contains("0x05 (extended)"),
        "{t}"
    );
    assert_eq!(ok(&["cat", p, "hello.txt", "--partition", "1"]), "hello");
    assert_eq!(ok(&["--partition", "5", "cat", p, "hello.txt"]), "HELLO");
    refused(
        &["info", p, "--partition", "2"],
        "partition 2: not a FAT volume",
    );
    refused(&["info", p, "--partition", "3"], "extended partition");
    refused(&["info", p, "--partition", "4"], "no such partition");
    assert_eq!(
        std::fs::read(&img.0).unwrap(),
        bytes,
        "the image is not written"
    );
}

#[test]
fn partitions_lists_a_gpt_and_every_command_takes_partition_n() {
    let bytes = gpt_disk(BPS, 400);
    let img = image_of("gpt", &bytes);
    let p = img.path();
    let j = ok(&["partitions", "--json", p]);
    assert!(
        j.starts_with("{\"table\": \"gpt\", \"block_size\": 512, \"partitions\": [{\"number\": 1, \"offset\": 20480, \"length\": 51200, \"type\": \"C12A7328-F81F-11D2-BA4B-00A0C93EC93B\", \"name\": \"EFI system\", \"extended\": false}"),
        "{j}"
    );
    assert!(j.contains("\"number\": 3, \"offset\": 122880"), "{j}");
    let t = ok(&["partitions", p]);
    assert!(
        t.starts_with("table gpt") && t.contains("EFI system"),
        "{t}"
    );

    assert!(ok(&["info", p, "--partition", "1"]).contains("Fat12"));
    assert!(ok(&["ls", "-r", p, "--partition", "2"]).contains("SUB/long name.txt"));
    assert!(ok(&["stat", p, "hello.txt", "--partition", "2"]).contains("size            5"));
    assert_eq!(ok(&["cat", p, "hello.txt", "--partition", "2"]), "HELLO");
    let dest = scratch("gpt-extract");
    ok(&[
        "extract",
        p,
        "/",
        dest.to_str().unwrap(),
        "--partition",
        "1",
    ]);
    assert_eq!(std::fs::read(dest.join("HELLO.TXT")).unwrap(), b"hello");
    std::fs::remove_dir_all(&dest).unwrap();

    refused(
        &["ls", p, "--partition", "3"],
        "partition 3: not a FAT volume",
    );
    refused(&["ls", p, "--partition", "4"], "no such partition");
    assert_eq!(
        std::fs::read(&img.0).unwrap(),
        bytes,
        "the image is not written"
    );
}

#[test]
fn a_damaged_primary_gpt_falls_back_to_the_backup_and_says_so() {
    // a wrong checksum, and a header the block-size probe cannot even recognise
    for (tag, at) in [("gpt-crc", BPS + 56), ("gpt-sig", BPS)] {
        let mut bytes = gpt_disk(BPS, 400);
        bytes[at] ^= 0xFF;
        let img = image_of(tag, &bytes);
        let out = run(&["cat", img.path(), "hello.txt", "--partition", "2"]);
        assert_eq!(out.stdout, b"HELLO", "{tag}");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("backup"),
            "{tag}"
        );
        bytes[399 * BPS] ^= 0xFF;
        std::fs::write(&img.0, &bytes).unwrap();
        refused(&["partitions", img.path()], "GPT");
    }
}

#[test]
fn disks_without_a_usable_table_and_bad_partition_options_are_refused() {
    let img = image_of("none", &vec![0u8; 4096]);
    let p = img.path();
    refused(&["partitions", p], "no MBR or GPT partition table");
    refused(
        &["ls", p, "--partition", "1"],
        "no MBR or GPT partition table",
    );
    std::fs::write(&img.0, [0u8; 100]).unwrap();
    refused(&["partitions", p], "no MBR or GPT partition table");
    // a bare volume has the boot signature too; its boot code is not a partition table
    std::fs::write(&img.0, tiny_volume()).unwrap();
    refused(&["partitions", p], "itself a FAT volume");
    refused(&["ls", p, "--partition", "1"], "itself a FAT volume");
    // a hybrid MBR
    let mut hybrid = gpt_disk(BPS, 400);
    mbr_record(&mut hybrid, 0, 1, 0x83, 300, 10);
    std::fs::write(&img.0, &hybrid).unwrap();
    refused(&["partitions", p], "hybrid");
    // a partition that ends after the disk does
    let mut long = mbr_disk();
    mbr_record(&mut long, 0, 0, 0x01, 10, 1000);
    std::fs::write(&img.0, &long).unwrap();
    refused(&["partitions", p], "past the end");

    std::fs::write(&img.0, mbr_disk()).unwrap();
    refused(&["ls", p, "--partition", "0"], "numbered from 1");
    refused(&["ls", p, "--partition", "6"], "no such partition");
    refused(&["ls", p, "--partition", "x"], "not a partition number");
    refused(
        &["ls", p, "--partition", "99999999999999999999"],
        "not a partition number",
    );
    refused(
        &["ls", p, "--partition", "1", "--offset", "0"],
        "cannot be used with",
    );
    refused(
        &["ls", p, "--partition", "1", "--length", "1K"],
        "cannot be used with",
    );
    refused(
        &["partitions", p, "--partition", "1"],
        "partitions reads the whole disk",
    );
    refused(
        &["partitions", p, "--offset", "0"],
        "partitions reads the whole disk",
    );
    refused(
        &["partitions", p, "--length", "1K"],
        "partitions reads the whole disk",
    );
    refused(&["partitions", p, "extra"], "usage");
    // the volume of partition 1 is still reachable the old way
    assert_eq!(
        ok(&["cat", p, "hello.txt", "--offset", "5120", "--length", "50K"]),
        "hello"
    );
}

#[test]
fn image_open_a_partition_of_a_vhdx() {
    for (tag, disk) in [("vhdx-gpt", gpt_disk(BPS, 2048)), ("vhdx-mbr", mbr_disk())] {
        let bytes = vhdx_of(&disk, 512).build();
        let img = image_of(tag, &bytes);
        let p = img.path();
        assert!(ok(&["partitions", p]).contains("table "), "{tag}");
        assert_eq!(
            ok(&["cat", p, "hello.txt", "--partition", "1"]),
            "hello",
            "{tag}"
        );
        assert!(ok(&["ls", p, "sub", "--partition", "1"]).contains("long name.txt"));
        assert_eq!(
            std::fs::read(&img.0).unwrap(),
            bytes,
            "the image is not written"
        );
        // without --partition the volume is the whole virtual disk, which here holds a partition table
        refused(&["info", p], "not a FAT volume");
    }
}

#[test]
fn a_vhdx_with_4096_byte_sectors_reads_its_gpt_and_refuses_an_mbr() {
    let gpt = gpt_disk(4096, 256);
    let img = image_of("vhdx-4k", &vhdx_of(&gpt, 4096).build());
    let t = ok(&["partitions", img.path()]);
    assert!(t.starts_with("table gpt, 4096-byte blocks"), "{t}");
    assert_eq!(
        ok(&["cat", img.path(), "hello.txt", "--partition", "2"]),
        "HELLO"
    );
    std::fs::write(&img.0, vhdx_of(&mbr_disk(), 4096).build()).unwrap();
    refused(&["partitions", img.path()], "other than 512 bytes");
}

#[test]
fn a_differencing_vhdx_is_refused() {
    let locator = vhdx::locator(&[
        ("parent_linkage", &vhdx::braced(vhdx::guid(1))),
        ("relative_path", ".\\parent.vhdx"),
    ]);
    let bytes = vhdx::ImageBuilder::new(vhdx::MB, 1 << 20, 512)
        .differencing(locator)
        .build();
    let img = image_of("vhdx-diff", &bytes);
    refused(&["partitions", img.path()], "differencing VHDX");
    refused(&["ls", img.path(), "--partition", "1"], "differencing VHDX");
}

#[test]
fn a_vhdx_log_is_replayed_in_memory_and_the_file_is_left_alone() {
    let disk = mbr_disk();
    let mut b = vhdx::ImageBuilder::new(vhdx::MB, 1 << 20, 512);
    // the partition table is only in the log: the first 4 KiB of the block are still zero in the file
    let mb = b.present_block(0, |i| {
        if i < 4096 {
            0
        } else {
            disk.get(i).copied().unwrap_or(0)
        }
    });
    let sector: [u8; 4096] = disk[..4096].try_into().unwrap();
    b.set_log(&vhdx::log_entry_overwrite(
        vhdx::guid(0x1C),
        1,
        mb * vhdx::MB,
        &sector,
    ));
    let bytes = b.build();
    let img = image_of("vhdx-log", &bytes);
    let out = run(&["cat", img.path(), "hello.txt", "--partition", "1"]);
    assert_eq!(
        out.stdout,
        b"hello",
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stderr).contains("replayed in memory"));
    assert_eq!(
        std::fs::read(&img.0).unwrap(),
        bytes,
        "the image is not written"
    );
}

/// Damaged tables and damaged containers: the tool exits 0 or 1, never a panic.
#[test]
fn hostile_disk_images_never_make_the_tool_panic() {
    let img = Img::new("hostile-disk");
    let p = img.path();
    let check = |bytes: &[u8], what: &str| {
        std::fs::write(&img.0, bytes).unwrap();
        for args in [
            vec!["partitions", p],
            vec!["ls", "-r", p, "--partition", "1"],
        ] {
            let out = run(&args);
            assert!(
                matches!(out.status.code(), Some(0 | 1)),
                "{what}: {args:?}: {:?}",
                out.status
            );
        }
    };
    let mbr = mbr_disk();
    for at in (446..512).chain(140 * BPS + 446..141 * BPS).step_by(3) {
        for v in [0x00u8, 0xFF] {
            let mut d = mbr.clone();
            d[at] = v;
            check(&d, &format!("mbr byte {at} = {v:#x}"));
        }
    }
    // huge values in the GPT, with the checksums made right again so that they are reached
    let gpt = gpt_disk(BPS, 400);
    let fields = [
        (BPS + 40, 8),
        (BPS + 48, 8),
        (BPS + 72, 8),
        (BPS + 80, 4),
        (BPS + 84, 4),
        (2 * BPS + 32, 8),
        (2 * BPS + 40, 8),
    ];
    for (at, n) in fields {
        for v in [0x00u8, 0xFF] {
            let mut d = gpt.clone();
            d[at..at + n].fill(v);
            if at != BPS + 72 {
                seal_gpt(&mut d, BPS, 1);
            }
            d[399 * BPS] = 0; // no backup to fall back on
            check(&d, &format!("gpt field {at} = {v:#x}"));
        }
    }
    let container = vhdx_of(&mbr, 512).build();
    // the file identifier, a header, the region table, the BAT and the metadata table and items
    let regions = [
        (0, 16),
        (131_072, 131_072 + 80),
        (196_608, 196_608 + 80),
        (1 << 20, (1 << 20) + 8),
        (2 << 20, (2 << 20) + 192),
        ((2 << 20) + 65_536, (2 << 20) + 65_536 + 8),
    ];
    for (lo, hi) in regions {
        for at in (lo..hi).step_by(5) {
            let mut d = container.clone();
            d[at] ^= 0xFF;
            check(&d, &format!("vhdx byte {at}"));
        }
    }
    check(&container[..container.len() / 2], "vhdx cut in half");
    check(&container[..600], "vhdx of 600 bytes");
}

/// Env-gated (`FATKIT_VHDX_FIXTURE`): the VHDX files of `tools/make_vhdx_fixture.ps1`, partitioned by `sfdisk`,
/// formatted by `mkfs.fat`, filled by `mtools` and converted by `qemu-img`. The variable names `gpt.vhdx`; `mbr.vhdx`,
/// `fixed.vhdx` and `gpt.img` are expected beside it.
#[test]
fn image_open_partitions_of_qemu_made_images() {
    let Some(gpt) = std::env::var_os("FATKIT_VHDX_FIXTURE") else {
        return;
    };
    let gpt = PathBuf::from(gpt);
    let dir = gpt.parent().unwrap();
    let cases = [
        (gpt.clone(), "gpt", [1, 2]),
        (dir.join("fixed.vhdx"), "gpt", [1, 2]),
        (dir.join("gpt.img"), "gpt", [1, 2]),
        (dir.join("mbr.vhdx"), "mbr", [1, 5]),
    ];
    for (path, table, [first, second]) in cases {
        let p = path.to_str().unwrap();
        let j = ok(&["partitions", "--json", p]);
        assert!(j.contains(&format!("\"table\": \"{table}\"")), "{p}: {j}");
        for (n, fat) in [(first, "Fat12"), (second, "Fat16")] {
            let n = n.to_string();
            let info = ok(&["info", p, "--partition", &n]);
            assert!(info.contains(fat), "{p} partition {n}: {info}");
            assert_eq!(
                ok(&["cat", p, "hello.txt", "--partition", &n]),
                format!("hello from the {fat} partition\n"),
                "{p}"
            );
            let big = run(&["cat", p, "sub/a long file name.bin", "--partition", &n]);
            let want: Vec<u8> = (0..300_000usize).map(|i| (i * 7 + i / 251) as u8).collect();
            assert!(big.stdout == want, "{p} partition {n}: big file");
        }
        eprintln!("{p}: partitions {first} and {second} read");
    }
}

/// `tiny_volume` with `HELLO.TXT` claiming 600 bytes while the FAT entry of its only cluster says "free": the first
/// cluster reads, and following the chain then fails.
fn broken_chain_volume() -> Vec<u8> {
    let mut v = tiny_volume();
    v[3 * BPS + 28..3 * BPS + 32].copy_from_slice(&600u32.to_le_bytes());
    set_fat12(&mut v, 2, 0);
    v
}

#[test]
fn a_failed_extract_leaves_no_partial_file_and_says_what_is_left() {
    let img = image_of("partial", &broken_chain_volume());
    let file = scratch("partial-file");
    let out = run(&["extract", img.path(), "hello.txt", file.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1));
    assert!(!file.exists(), "a partial file looks like a good one");

    // in a tree, what was extracted before the failure stays, and the message says so
    let dir = scratch("partial-tree");
    let out = run(&["extract", img.path(), "/", dir.to_str().unwrap()]);
    let message = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{message}");
    assert!(!dir.join("HELLO.TXT").exists(), "{message}");
    assert!(message.contains("incomplete"), "{message}");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn an_extract_error_cannot_drive_the_terminal() {
    let mut v = broken_chain_volume();
    let root = 3 * BPS;
    // a long name with an escape sequence over the file whose chain is broken
    let alias = b"EVIL    TXT";
    let mut entry = short(alias, 0x20, 2, 600);
    for b in &mut v[root..root + 6 * 32] {
        *b = 0;
    }
    v[root..root + 32].copy_from_slice(&long_entry("\u{1b}[2J.txt", alias));
    entry[11] = 0x20;
    v[root + 32..root + 64].copy_from_slice(&entry);
    let img = image_of("escape", &v);
    let dir = scratch("escape");
    let out = run(&["extract", img.path(), "/", dir.to_str().unwrap()]);
    let message = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{message}");
    assert!(message.contains("[2J.txt"), "{message:?}");
    assert!(!message.contains('\u{1b}'), "{message:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// An output that refuses every write, as a closed pipe does: here the write end of a pipe whose reader has
/// exited.
#[cfg(unix)]
fn closed_pipe() -> Stdio {
    let mut child = Command::new(env!("CARGO_BIN_EXE_fatkit-cli"))
        .stdin(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let pipe = child.stdin.take().unwrap();
    child.wait().unwrap();
    pipe.into()
}

/// The same on Windows, where `std` relays a child's pipe through another one that stays open: a handle that was
/// opened for reading only.
#[cfg(windows)]
fn closed_pipe() -> Stdio {
    std::fs::File::open(env!("CARGO_BIN_EXE_fatkit-cli"))
        .unwrap()
        .into()
}

#[test]
fn a_closed_pipe_is_not_a_panic() {
    let img = image_of("pipe", &mbr_disk());
    let p = img.path();
    for args in [
        &["info", p][..],
        &["info", "--json", p],
        &["stat", p, "hello.txt"],
        &["stat", "--json", p, "hello.txt"],
        &["stat", p, "/"],
        &["stat", "--json", p, "/"],
        &["ls", p],
        &["cat", p, "hello.txt"],
    ] {
        let mut args = args.to_vec();
        args.extend(["--partition", "1"]);
        let status = Command::new(env!("CARGO_BIN_EXE_fatkit-cli"))
            .args(&args)
            .stdout(closed_pipe())
            .stderr(Stdio::null())
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(1), "{args:?}");
    }
    let status = Command::new(env!("CARGO_BIN_EXE_fatkit-cli"))
        .args(["partitions", p])
        .stdout(closed_pipe())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(1));

    // messages have nowhere to go either: the work is still done and the status still says how it went
    let dir = scratch("nostderr");
    let status = Command::new(env!("CARGO_BIN_EXE_fatkit-cli"))
        .args(["extract", p, "/", dir.to_str().unwrap(), "--partition", "1"])
        .stderr(closed_pipe())
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(0));
    std::fs::remove_dir_all(&dir).unwrap();
    let status = Command::new(env!("CARGO_BIN_EXE_fatkit-cli"))
        .args(["cat", p, "missing", "--partition", "1"])
        .stderr(closed_pipe())
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(1));
}

#[test]
fn an_argument_that_is_not_unicode_is_refused() {
    #[cfg(unix)]
    let odd = {
        use std::os::unix::ffi::OsStringExt as _;
        std::ffi::OsString::from_vec(vec![b'a', 0xFF])
    };
    #[cfg(windows)]
    let odd = {
        use std::os::windows::ffi::OsStringExt as _;
        std::ffi::OsString::from_wide(&[u16::from(b'a'), 0xD800])
    };
    let out = Command::new(env!("CARGO_BIN_EXE_fatkit-cli"))
        .arg("info")
        .arg(odd)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(String::from_utf8_lossy(&out.stderr).contains("Unicode"));
}

/// A link that leads nowhere is still something at the destination: it is refused and not written through.
#[test]
fn extract_refuses_a_dangling_link_as_destination() {
    let img = Img::new("dangling");
    let target = scratch("dangling-target");
    let link = scratch("dangling-link");
    let _ = std::fs::remove_file(&link);
    let _ = std::fs::remove_dir(&link);
    #[cfg(unix)]
    std::os::unix::fs::symlink(&target, &link).unwrap();
    // a junction needs no privilege, unlike a symbolic link
    #[cfg(windows)]
    assert!(
        Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .args([&link, &target])
            .output()
            .unwrap()
            .status
            .success()
    );
    for source in ["hello.txt", "/"] {
        let out = run(&["extract", img.path(), source, link.to_str().unwrap()]);
        let message = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{source}: {message}");
        assert!(
            message.contains("already exists; extract never overwrites"),
            "{source}: {message}"
        );
        assert!(!target.exists(), "{source}: written through the link");
    }
    // a junction is removed as a directory, a Unix link as a file
    std::fs::remove_dir(&link)
        .or_else(|_| std::fs::remove_file(&link))
        .unwrap();
}

/// A FAT12 volume with `depth` directories nested one in the next, each with a 255-character long name, and
/// `files` empty files in the deepest. Under 500 KiB, but every one of those files has a path of some 25,000
/// characters.
fn deep_volume(depth: usize, files: usize) -> Vec<u8> {
    let name = "n".repeat(255);
    let alias = b"N~1        ";
    // the 20 long entries of the name, last part first (S24 to S26), then the short entry
    let subdirectory = |cluster: u16| {
        let mut units: Vec<u16> = name.encode_utf16().collect();
        units.push(0);
        units.resize(20 * 13, 0xFFFF);
        let mut slots = Vec::new();
        for ord in (1..=20u8).rev() {
            let mut e = long_entry("x", alias); // for its attribute and checksum
            e[0] = if ord == 20 { 0x40 | ord } else { ord };
            let part = &units[13 * usize::from(ord - 1)..][..13];
            for (i, u) in part.iter().enumerate() {
                let off = match i {
                    0..=4 => 1 + 2 * i,
                    5..=10 => 14 + 2 * (i - 5),
                    _ => 28 + 2 * (i - 11),
                };
                e[off..off + 2].copy_from_slice(&u.to_le_bytes());
            }
            slots.extend(e);
        }
        slots.extend(short(alias, 0x10, cluster, 0));
        slots
    };
    let dots = |own: u16| {
        let mut v = short(b".          ", 0x10, own, 0).to_vec();
        v.extend(short(b"..         ", 0x10, 0, 0));
        v
    };
    // the clusters of each directory below the root: two for each but the last
    let leaf = (files + 2) * 32;
    let clusters = 2 * (depth - 1) + leaf.div_ceil(BPS);
    let fat_sectors = ((clusters + 2) * 3 / 2 + 1).div_ceil(BPS);
    let root_at = 1 + 2 * fat_sectors;
    let data_at = root_at + 2; // 32 root entries
    let total = data_at + clusters;
    assert!(clusters < 4085, "FAT12");

    let mut v = vec![0u8; total * BPS];
    v[..BPS].copy_from_slice(&tiny_volume()[..BPS]);
    v[17..19].copy_from_slice(&32u16.to_le_bytes());
    v[19..21].copy_from_slice(&(total as u16).to_le_bytes());
    v[22..24].copy_from_slice(&(fat_sectors as u16).to_le_bytes());
    let mut fat = vec![0u16; clusters + 2];
    fat[0] = 0xFF8;
    fat[1] = 0xFFF;
    let first_of = |level: usize| 2 + 2 * (level - 1);
    for level in 1..=depth {
        let first = first_of(level);
        let count = if level == depth {
            leaf.div_ceil(BPS)
        } else {
            2
        };
        for (n, next) in fat.iter_mut().enumerate().skip(first).take(count) {
            *next = if n + 1 == first + count {
                0xFFF
            } else {
                (n + 1) as u16
            };
        }
        let mut slots = dots(first as u16);
        if level == depth {
            for i in 0..files {
                let short_name: [u8; 11] = format!("F{i:07}   ").as_bytes().try_into().unwrap();
                slots.extend(short(&short_name, 0x20, 0, 0));
            }
        } else {
            slots.extend(subdirectory(first_of(level + 1) as u16));
        }
        let at = (data_at + first - 2) * BPS;
        v[at..at + slots.len()].copy_from_slice(&slots);
    }
    for (n, val) in fat.iter().enumerate() {
        for copy in 0..2 {
            let off = (1 + copy * fat_sectors) * BPS + n + n / 2;
            if n % 2 == 1 {
                v[off] |= ((val & 0x0F) << 4) as u8;
                v[off + 1] = (val >> 4) as u8;
            } else {
                v[off] = *val as u8;
                v[off + 1] |= (val >> 8) as u8;
            }
        }
    }
    let root = subdirectory(first_of(1) as u16);
    v[root_at * BPS..root_at * BPS + root.len()].copy_from_slice(&root);
    v
}

/// The most memory the process has had resident, where this test knows how to ask.
fn peak_memory(pid: u32) -> Option<u64> {
    if cfg!(windows) {
        let script = format!("(Get-Process -Id {pid}).PeakWorkingSet64");
        let out = Command::new("powershell")
            .args(["-NoProfile", "-Command", &script])
            .output()
            .unwrap();
        Some(text(&out).trim().parse().unwrap())
    } else {
        let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
        let line = status.lines().find(|l| l.starts_with("VmHWM:"))?;
        Some(line.split_whitespace().nth(1)?.parse::<u64>().ok()? * 1024)
    }
}

/// A small image can describe a great many very long paths. The tree is held once, not once per path.
#[test]
fn a_deep_tree_does_not_cost_memory_for_every_path() {
    #![allow(clippy::naive_bytecount)] // no dependency for a test that counts lines
    use std::io::Read as _;

    let (depth, files) = (100, 10_000);
    let bytes = deep_volume(depth, files);
    assert!(bytes.len() < 500 << 10);
    let img = image_of("deep", &bytes);
    let mut child = Command::new(env!("CARGO_BIN_EXE_fatkit-cli"))
        .args(["ls", "-r", img.path()])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut out = child.stdout.take().unwrap();
    // once the first byte is out the tree has been read, and the unread pipe holds the process where it is
    let mut buf = vec![0u8; 64 * 1024];
    out.read_exact(&mut buf[..1]).unwrap();
    let peak = peak_memory(child.id());
    let mut lines = 0;
    loop {
        let n = out.read(&mut buf).unwrap();
        if n == 0 {
            break;
        }
        lines += buf[..n].iter().filter(|&&b| b == b'\n').count();
    }
    assert!(child.wait().unwrap().success());
    assert_eq!(lines, depth + files, "every entry is still listed");
    if let Some(peak) = peak {
        assert!(peak < 128 << 20, "peak resident memory {peak} bytes");
    }
}

/// A virtual disk without a partition table is a volume, and is opened the way `partitions` says to.
#[test]
fn a_vhdx_holding_a_bare_volume_opens_without_partition() {
    let bytes = vhdx_of(&tiny_volume(), 512).build();
    let img = image_of("vhdx-bare", &bytes);
    let p = img.path();
    refused(&["partitions", p], "itself a FAT volume");
    assert_eq!(ok(&["cat", p, "hello.txt"]), "hello");
    // --offset and --length address the file itself
    refused(&["info", p, "--offset", "0"], "not a FAT volume");
}
