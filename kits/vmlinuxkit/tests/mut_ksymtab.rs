//! Tests added from a `cargo mutants --file src/ksymtab.rs` run: each names the behaviour a surviving mutant had
//! left unchecked. The images are synthetic (`tests/common/ksymtab.rs` is written from the descriptions, never
//! from the reader).
#![allow(
    dead_code,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::too_many_lines
)]

#[path = "common/ksymtab.rs"]
mod semit;

use vmlinuxkit::{CrcState, Endian, Error, KsymImage, Ksymtab, Vmlinux};

const BASE32: u32 = 0x1000_0000;

/// An image of entries whose name is short and whose namespace has no end, `entries` of them, then `pad` zero
/// bytes (each costs the search a little, and adds 64 units to its budget).
fn costly(entries: usize, pad: usize) -> Vec<u8> {
    let mut d = Vec::new();
    d.extend_from_slice(b"_printk\0init_uts_ns\0kfree\0");
    for i in 0..32 {
        d.extend_from_slice(format!("pad{i}\0").as_bytes());
    }
    let abc = d.len();
    d.extend_from_slice(b"abc\0");
    let long = d.len();
    d.extend(std::iter::repeat_n(b'A', 600));
    d.push(0);
    while d.len() % 4 != 0 {
        d.push(0xff);
    }
    let word = |at: usize| (BASE32 + u32::try_from(at).unwrap()).to_le_bytes();
    for _ in 0..entries {
        d.extend_from_slice(&word(0));
        d.extend_from_slice(&word(abc));
        d.extend_from_slice(&word(long));
    }
    d.resize(d.len() + pad, 0);
    d
}

fn outcome(d: &[u8]) -> Option<Error> {
    let image = KsymImage::flat(
        d,
        u64::from(BASE32),
        d.len() as u64,
        32,
        Endian::Little,
        Some(40),
    )
    .unwrap();
    Ksymtab::search(&image).err()
}

/// The search is paid for by what it reads, to the unit: one for each entry looked at, plus the bytes of the
/// strings it read for it, a namespace that has no end counting as the longest a string may be. The image is
/// 20000 such entries; `pad` zero bytes at its end raise the budget by 64 each and cost the search almost
/// nothing, so there is one length at which the work just fits. Charging one less for each entry, or counting
/// the name's bytes into the namespace's, moves that length by hundreds of bytes.
#[test]
fn ksymtab_search_budget_is_exact() {
    assert_eq!(outcome(&costly(20_000, 153_549)), Some(Error::Limit));
    assert_eq!(outcome(&costly(20_000, 153_550)), Some(Error::Missing));
}

/// Half of the CRC words point into the image and half do not, all non-zero and different.
fn crc_image(pointing: usize) -> semit::Image {
    let syms: Vec<semit::Sym> = semit::symbols(semit::BASE64)
        .into_iter()
        .take(40)
        .map(|mut s| {
            s.gpl = false;
            s
        })
        .collect();
    let o = semit::Opts {
        crcs: semit::Crcs::Literal,
        ..semit::Opts::default()
    };
    let mut img = semit::build_with(o, syms);
    for i in 0..40 {
        // A slot holds a distance from itself: back into the image, or far past its end.
        let delta: i32 = if i < pointing {
            -0x40 - i as i32 * 4
        } else {
            0x7000_0000 + i as i32
        };
        let at = img.kcrctab + 4 * i;
        img.bytes[at..at + 4].copy_from_slice(&delta.to_le_bytes());
    }
    img
}

fn crc_state(img: &semit::Image) -> CrcState {
    let image = KsymImage::from_vmlinux(&img.bytes, &Vmlinux::parse(&img.bytes).unwrap()).unwrap();
    Ksymtab::search(&image).unwrap().crc_state()
}

/// Words that point into the image are read as distances (a relative CRC array) only when all do; when more than
/// half do, the array is neither that nor CRC values and is not reported, but when exactly half do, it is
/// values.
#[test]
fn ksymtab_crc_words_pointing_into_the_image() {
    assert_eq!(crc_state(&crc_image(20)), CrcState::Found, "half");
    assert_eq!(
        crc_state(&crc_image(21)),
        CrcState::Unrecognised,
        "just over half"
    );
    assert_eq!(
        crc_state(&crc_image(30)),
        CrcState::Unrecognised,
        "three quarters"
    );
    assert_eq!(crc_state(&crc_image(5)), CrcState::Found, "a few");
}
