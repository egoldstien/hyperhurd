//! The allocation probe for ROADMAP row `fat.hostile.alloc`: crafted hostile volumes run through
//! `Volume::open`, `walk_with_budget`, `resolve`, `read_file` and `file_report` under a counting
//! global allocator, asserting a bound on the largest single allocation and on the peak live bytes of
//! each run.
//!
//! Every volume is **derived**: built by the test builder (`tests/common`, from `docs/sources.md` S2
//! to S24) and then damaged; none is a capture. One `#[test]` only: the allocator is process-wide, so
//! the cases run one after another and each run resets the counters. Images are built before the
//! reset, and the source is a sparse in-memory type that allocates nothing on read.
//!
//! Bounds, and why they are these numbers (the table is printed with `--nocapture`):
//!
//! - The largest thing the crate allocates is a name: a long name is at most 255 UTF-16 units
//!   (S28), so its `Vec<u16>` is under 512 bytes and its lossy `String` under 800. A single
//!   allocation over [`SINGLE`] means a field sized it.
//! - The peak is the deepest walk: at most `MAX_DEPTH` (128) frames, each holding one entry (a few
//!   hundred bytes) and the path stack. [`PEAK`] allows that and slack.

#![allow(clippy::cast_possible_truncation, clippy::too_many_lines, dead_code)]

#[path = "../../tests/common/mod.rs"]
mod common;

use std::hint::black_box;

use common::img::{Img, lfn_entries};
use common::{K, Sparse};
use fatkit::volume::Volume;
use fatkit_allocprobe::counting_alloc::Counting;

#[global_allocator]
static ALLOC: Counting = Counting::new();

/// Largest single allocation: a long name's code units or its lossy string, with slack.
const SINGLE: u64 = 4 * 1024;
/// Peak live bytes: 128 nested directories, each holding an entry, plus the path stack and slack.
const PEAK: u64 = 256 * 1024;

/// Open, walk, resolve and read whatever the image holds, as the real checks do.
fn exercise(src: &Sparse) {
    let Ok(vol) = Volume::open(src) else {
        return;
    };
    black_box(vol.fsinfo().ok());
    let _ = vol.walk_with_budget(20_000, &mut |w| {
        if !w.entry.is_directory() {
            let mut b = [0u8; 700];
            black_box(vol.read_file(w.entry, 0, &mut b).ok());
            black_box(vol.file_report(w.entry).ok());
        }
        black_box(w.entry.modified().ok());
        black_box(w.entry.name());
        Ok(())
    });
    black_box(vol.resolve("sub/inner.txt").ok());
    black_box(vol.resolve("a rather long file name.txt").ok());
}

fn tree(k: K) -> Img {
    let count = match k {
        K::F12 => 200,
        K::F16 => 5000,
        K::F32 => 65525,
    };
    let mut img = Img::new(k, count, 1);
    let short = b"LONGNA~1TXT";
    let mut root = lfn_entries("a rather long file name.txt", short);
    root.push(img.short(short, 0x20, 5, 600));
    root.push(img.short(b"SUB        ", 0x10, 4, 0));
    img.put_root(&root);
    img.chain(&[4]);
    img.chain(&[5, 6]);
    img.put_cluster(5, &[0xAB; 512]);
    img.put_cluster(6, &[0xCD; 88]);
    let mut sub = img.dot_entries(4, 0).to_vec();
    sub.push(img.short(b"INNER   TXT", 0x20, 7, 3));
    img.put_dir(4, &sub);
    img.chain(&[7]);
    img.put_cluster(7, b"abc");
    img
}

#[test]
fn crafted_volumes_allocate_nothing_proportional_to_a_field() {
    let mut cases: Vec<(String, Sparse)> = Vec::new();
    // every size, count and offset field of the boot sector at its extremes
    let fields: [(u64, usize); 14] = [
        (11, 2),
        (13, 1),
        (14, 2),
        (16, 1),
        (17, 2),
        (19, 2),
        (22, 2),
        (32, 4),
        (36, 4),
        (40, 2),
        (42, 2),
        (44, 4),
        (48, 2),
        (50, 2),
    ];
    for k in [K::F12, K::F16, K::F32] {
        for (off, width) in fields {
            let max = if width == 4 {
                u64::from(u32::MAX)
            } else {
                (1u64 << (8 * width)) - 1
            };
            for v in [0, 1, 2, 0x80, 0x1000, max / 2, max - 1, max] {
                let mut img = tree(k);
                img.src.patch(off, &v.to_le_bytes()[..width]);
                cases.push((format!("{k:?} field {off} = {v:#x}"), img.src));
            }
        }
    }
    // directory entries with the largest cluster and size values
    for (cluster, size) in [
        (u32::MAX, u32::MAX),
        (0x0FFF_FFFF, 1),
        (2, u32::MAX),
        (1, 1),
        (0, 5),
    ] {
        let mut img = tree(K::F32);
        let e = img.short(b"EVIL    BIN", 0x20, cluster, size);
        let d = img.short(b"EVILDIR    ", 0x10, cluster, 0);
        img.put_root(&[e, d]);
        cases.push((format!("evil entry {cluster:#x}/{size:#x}"), img.src));
    }
    // a directory at and over the 65,536-entry limit (64 KiB clusters)
    for clusters in [32u32, 33] {
        let mut img = Img::new(K::F16, 5000, 128);
        let list: Vec<u32> = (3..3 + clusters).collect();
        img.chain(&list);
        let file = img.short(b"F          ", 0x20, 0, 0);
        let cluster: Vec<u8> = (0..2048).flat_map(|_| file).collect();
        for c in &list {
            img.put_cluster(*c, &cluster);
        }
        let d = img.short(b"BIG        ", 0x10, 3, 0);
        img.put_root(&[d]);
        cases.push((format!("directory of {clusters} clusters"), img.src));
    }
    // 129 nested directories: one past the depth cap
    {
        let mut img = Img::new(K::F16, 5000, 1);
        for i in 0..129u32 {
            img.chain(&[3 + i]);
            let child = img.short(b"D          ", 0x10, 4 + i, 0);
            img.put_dir(3 + i, &[child]);
        }
        let first = img.short(b"D          ", 0x10, 3, 0);
        img.put_root(&[first]);
        cases.push(("129 nested directories".to_string(), img.src));
    }
    // a chain that loops, and a file that claims 4 GiB on a 600-byte chain
    {
        let mut img = tree(K::F16);
        img.set_fat(5, 6);
        img.set_fat(6, 5);
        cases.push(("looping chain".to_string(), img.src));
        let mut img = tree(K::F16);
        let e = img.short(b"HUGE    BIN", 0x20, 5, u32::MAX);
        img.put_root(&[e]);
        cases.push(("file size u32::MAX".to_string(), img.src));
    }

    let mut worst_single = 0;
    let mut worst_peak = 0;
    for (name, src) in &cases {
        ALLOC.reset();
        exercise(src);
        let s = ALLOC.stats();
        worst_single = worst_single.max(s.max_single);
        worst_peak = worst_peak.max(s.peak_live);
        assert!(
            s.max_single <= SINGLE,
            "{name}: single allocation {} bytes",
            s.max_single
        );
        assert!(s.peak_live <= PEAK, "{name}: peak {} bytes", s.peak_live);
    }
    eprintln!(
        "{} cases, largest single allocation {worst_single} bytes, largest peak {worst_peak} bytes",
        cases.len()
    );
}
