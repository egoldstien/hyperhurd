//! The allocation probe for ROADMAP row `hostile.alloc`: a table of crafted hostile images run through
//! `Image::parse`, the certificate walk, `hash_ranges` and `digest_update` under a counting global
//! allocator, asserting a bound on the largest single allocation and on the peak live bytes of each run.
//!
//! Every image is **derived**: a small signed PE32+ built from `docs/sources.md` and then damaged; none is
//! a capture. One `#[test]` only: the allocator is process-wide, so the cases run one after another and each
//! resets the counters. The image is built before the reset.
//!
//! The bound is [`SINGLE`]: the image is about 0.6 KiB, so an allocation of a megabyte means a field sized
//! it. (The section table is capped at 96 entries and the certificate walk at 4096 entries by `Limits`.)

use pekit::digest::Trailing;
use pekit::{Image, Limits};
use pekit_allocprobe::counting_alloc::Counting;

#[global_allocator]
static ALLOC: Counting = Counting::new();

const E_LFANEW: usize = 0x40;
const OPT: usize = E_LFANEW + 24;
/// Largest single allocation any run may make.
const SINGLE: u64 = 1 << 20;
/// Peak live bytes any run may reach.
const PEAK: u64 = 4 << 20;

fn put32(v: &mut [u8], at: usize, x: u32) {
    v[at..at + 4].copy_from_slice(&x.to_le_bytes());
}

fn put16(v: &mut [u8], at: usize, x: u16) {
    v[at..at + 2].copy_from_slice(&x.to_le_bytes());
}

/// A small signed PE32+ image: headers, one section, a 16-byte certificate table at the end.
fn signed_image() -> Vec<u8> {
    let mut v = vec![0u8; 0x200];
    v[0..2].copy_from_slice(b"MZ");
    put32(&mut v, 0x3c, 0x40);
    v[E_LFANEW..E_LFANEW + 4].copy_from_slice(b"PE\0\0");
    put16(&mut v, E_LFANEW + 4, 0x8664);
    put16(&mut v, E_LFANEW + 6, 1);
    put16(&mut v, E_LFANEW + 20, 240);
    put16(&mut v, OPT, 0x20b);
    put32(&mut v, OPT + 32, 0x1000);
    put32(&mut v, OPT + 36, 0x200);
    put32(&mut v, OPT + 56, 0x2000);
    put32(&mut v, OPT + 60, 0x200);
    put32(&mut v, OPT + 108, 16);
    let sec = OPT + 240;
    v[sec..sec + 5].copy_from_slice(b".text");
    put32(&mut v, sec + 16, 0x20);
    put32(&mut v, sec + 20, 0x200);
    v.extend_from_slice(&[0x90; 0x20]);
    let at = u32::try_from(v.len()).unwrap();
    put32(&mut v, OPT + 144, at);
    put32(&mut v, OPT + 148, 16);
    v.extend_from_slice(&16u32.to_le_bytes());
    v.extend_from_slice(&[0, 2, 2, 0]);
    v.extend_from_slice(b"SIGNATUR");
    v
}

/// Everything a caller can ask of an image.
fn exercise(buf: &[u8]) {
    if let Ok(img) = Image::parse(buf, &Limits::default()) {
        let _ = img.headers().violations();
        if let Some(t) = img.certificates() {
            for e in t.entries() {
                let _ = e.blob();
            }
        }
        for policy in [Trailing::Hash, Trailing::Skip] {
            let _ = img.hash_ranges(policy);
            let _ = img.digest_update(policy, |_| {});
        }
    }
}

type Damage = fn(&mut Vec<u8>);

fn cases() -> Vec<(&'static str, Damage)> {
    vec![
        ("intact", |_| {}),
        ("e_lfanew 0xFFFFFFFF", |v| {
            put32(v, 0x3c, u32::MAX);
        }),
        ("e_lfanew 0xFFFFFFFC", |v| {
            put32(v, 0x3c, 0xFFFF_FFFC);
        }),
        ("sections 0xFFFF", |v| {
            put16(v, E_LFANEW + 6, u16::MAX);
        }),
        ("optional header size 0xFFFF", |v| {
            put16(v, E_LFANEW + 20, u16::MAX);
        }),
        ("optional header size 0", |v| {
            put16(v, E_LFANEW + 20, 0);
        }),
        ("rva-and-sizes 0xFFFFFFFF", |v| {
            put32(v, OPT + 108, u32::MAX);
        }),
        ("size of headers 0xFFFFFFFF", |v| {
            put32(v, OPT + 60, u32::MAX);
        }),
        ("certificate offset 0xFFFFFFFF", |v| {
            put32(v, OPT + 144, u32::MAX);
        }),
        ("certificate size 0xFFFFFFFF", |v| {
            put32(v, OPT + 148, u32::MAX);
        }),
        ("certificate offset and size wrap", |v| {
            put32(v, OPT + 144, 0xFFFF_FFF8);
            put32(v, OPT + 148, 0x20);
        }),
        ("entry length 0xFFFFFFFF", |v| {
            let at = v.len() - 16;
            put32(v, at, u32::MAX);
        }),
        ("entry length 0", |v| {
            let at = v.len() - 16;
            put32(v, at, 0);
        }),
        ("section raw size 0xFFFFFFFF", |v| {
            put32(v, OPT + 240 + 16, u32::MAX);
        }),
        ("section raw offset 0xFFFFFFFF", |v| {
            put32(v, OPT + 240 + 20, u32::MAX);
        }),
        ("section raw offset and size wrap", |v| {
            put32(v, OPT + 240 + 16, 0x10);
            put32(v, OPT + 240 + 20, 0xFFFF_FFF8);
        }),
    ]
}

#[test]
fn crafted_counts_and_lengths_error_without_allocating() {
    let table = cases();
    let images: Vec<(&str, Vec<u8>)> = table
        .iter()
        .map(|(name, damage)| {
            let mut v = signed_image();
            damage(&mut v);
            (*name, v)
        })
        .collect();
    for (name, img) in &images {
        ALLOC.reset();
        exercise(std::hint::black_box(img));
        let s = ALLOC.stats();
        println!(
            "{name:<36} calls {:>4}  max single {:>8}  peak {:>8}",
            s.calls, s.max_single, s.peak_live
        );
        assert!(
            s.max_single <= SINGLE,
            "{name}: single allocation of {}",
            s.max_single
        );
        assert!(s.peak_live <= PEAK, "{name}: peak {}", s.peak_live);
    }
}
