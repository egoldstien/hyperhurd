//! More tests from the `cargo mutants --file src/ksymtab.rs` pass: the functions the first pass did not reach.
//! Images are synthetic (`tests/common/ksymtab.rs` is written from the descriptions, never from the reader).
#![allow(
    dead_code,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::too_many_lines
)]

#[path = "common/ksymtab.rs"]
mod semit;

use vmlinuxkit::{CrcState, KsymImage, Ksymtab, Vmlinux};

fn found(bytes: &[u8]) -> Vec<Option<u32>> {
    let image = KsymImage::from_vmlinux(bytes, &Vmlinux::parse(bytes).unwrap()).unwrap();
    let k = Ksymtab::search(&image).unwrap();
    assert_eq!(k.crc_state(), CrcState::Found);
    k.exports().map(|e| e.crc).collect()
}

/// An address one past the last byte the file holds (`vaddr + filesz`) is memory (`.bss`), not file content, so a
/// CRC word whose distance lands exactly there does not point into the image: the array holds values.
#[test]
fn ksymtab_address_just_past_the_file_bytes_is_not_in_the_file() {
    let syms: Vec<semit::Sym> = semit::symbols(semit::BASE64)
        .into_iter()
        .take(40)
        .map(|mut s| {
            s.gpl = false;
            s
        })
        .collect();
    let mut img = semit::build_with(semit::Opts::default(), syms);
    let mut want = Vec::new();
    let seg = Vmlinux::parse(&img.bytes)
        .unwrap()
        .load_segments()
        .next()
        .unwrap();
    let end = seg.vaddr + seg.filesz;
    for i in 0..40usize {
        let slot = semit::BASE64 + (img.kcrctab - semit::SEG) as u64 + 4 * i as u64;
        let delta = (end.wrapping_sub(slot)) as u32;
        let at = img.kcrctab + 4 * i;
        img.bytes[at..at + 4].copy_from_slice(&delta.to_le_bytes());
        want.push(Some(delta));
    }
    assert_eq!(found(&img.bytes), want);
}

/// Two loaded segments, the second starting exactly where the first one's file bytes end and linked at a gap
/// above it: a file offset on that boundary belongs to the second, so the table that starts there is at the
/// second's address.
#[test]
fn ksymtab_file_offset_on_a_segment_boundary_belongs_to_the_next_segment() {
    const GAP: u64 = 0x10_0000;
    let syms: Vec<semit::Sym> = semit::symbols(semit::BASE64).into_iter().take(40).collect();
    let o = semit::Opts {
        shape: semit::Shape::Abs2,
        crcs: semit::Crcs::None,
        split: semit::Split::One,
        ..semit::Opts::default()
    };
    let mut img = semit::build_with(o, syms);
    let x = img.ksymtab;
    let total = img.bytes.len();
    let (len, memsz) = {
        let b = &img.bytes;
        let p = |at: usize| u64::from_le_bytes(b[at..at + 8].try_into().unwrap());
        (p(64 + 32), p(64 + 40))
    };
    let first_len = (x - semit::SEG) as u64;
    let put = |b: &mut Vec<u8>, at: usize, v: u64| b[at..at + 8].copy_from_slice(&v.to_le_bytes());
    // The first segment now stops at the table; the second carries the rest, further up.
    put(&mut img.bytes, 64 + 32, first_len);
    put(&mut img.bytes, 64 + 40, first_len);
    img.bytes[56..58].copy_from_slice(&2u16.to_le_bytes());
    let ph = 64 + 56;
    img.bytes[ph..ph + 4].copy_from_slice(&1u32.to_le_bytes());
    img.bytes[ph + 4..ph + 8].copy_from_slice(&5u32.to_le_bytes());
    put(&mut img.bytes, ph + 8, x as u64);
    put(&mut img.bytes, ph + 16, semit::BASE64 + first_len + GAP);
    put(&mut img.bytes, ph + 24, 0);
    put(&mut img.bytes, ph + 32, len - first_len);
    put(&mut img.bytes, ph + 40, memsz - first_len);
    put(&mut img.bytes, ph + 48, 0x1000);
    // Whatever the pointers name in the second segment moved with it.
    for i in 0..40 {
        for at in [x + 16 * i, x + 16 * i + 8] {
            let v = u64::from_le_bytes(img.bytes[at..at + 8].try_into().unwrap());
            if v >= semit::BASE64 + first_len {
                put(&mut img.bytes, at, v + GAP);
            }
        }
    }
    assert_eq!(img.bytes.len(), total);
    let image = KsymImage::from_vmlinux(&img.bytes, &Vmlinux::parse(&img.bytes).unwrap()).unwrap();
    let k = Ksymtab::search(&image).unwrap();
    assert_eq!(k.len(), 40);
    assert_eq!(k.tables()[0].offset, x);
    assert_eq!(k.tables()[0].vaddr, semit::BASE64 + first_len + GAP);
}

/// The arrays between the tables and the strings are placed by the gap: `4 * entries` plus under 16 bytes of
/// alignment slack holds the CRCs. A gap with exactly 16 spare bytes is not one of the known arrangements.
#[test]
fn ksymtab_gap_of_a_full_slack_is_no_arrangement() {
    let syms: Vec<semit::Sym> = semit::symbols(semit::BASE64).into_iter().take(40).collect();
    let o = semit::Opts {
        shape: semit::Shape::Prel8,
        crcs: semit::Crcs::Literal,
        split: semit::Split::One,
        ..semit::Opts::default()
    };
    let spare = |spare: usize| {
        let mut img = semit::build_with(o, syms.clone());
        let n = 40;
        let at = img.kcrctab + 4 * n;
        img.bytes.splice(at..at, vec![0u8; spare]);
        // The names moved up by `spare`: so did the distance to them.
        for i in 0..n {
            let f = img.ksymtab + 8 * i + 4;
            let d = i32::from_le_bytes(img.bytes[f..f + 4].try_into().unwrap()) + spare as i32;
            img.bytes[f..f + 4].copy_from_slice(&d.to_le_bytes());
        }
        // The segment grew with it.
        for off in [64 + 32, 64 + 40] {
            let v = u64::from_le_bytes(img.bytes[off..off + 8].try_into().unwrap()) + spare as u64;
            img.bytes[off..off + 8].copy_from_slice(&v.to_le_bytes());
        }
        let image =
            KsymImage::from_vmlinux(&img.bytes, &Vmlinux::parse(&img.bytes).unwrap()).unwrap();
        let k = Ksymtab::search(&image).unwrap();
        assert_eq!(k.len(), 40);
        (k.crc_state(), k.exports().next().unwrap().crc)
    };
    assert_eq!(spare(0).0, CrcState::Found);
    assert_eq!(spare(12).0, CrcState::Found);
    assert_eq!(spare(15).0, CrcState::Found);
    assert_eq!(spare(16), (CrcState::Unrecognised, None));
}

/// Where a table's flag bytes begin is the first table's flags plus the entries before it: the second of two
/// tables reads its own, not the first's tail.
#[test]
fn ksymtab_second_table_flags_follow_the_first_tables() {
    let syms: Vec<semit::Sym> = semit::symbols(semit::BASE64).into_iter().take(40).collect();
    let o = semit::Opts {
        shape: semit::Shape::Prel8,
        crcs: semit::Crcs::Literal,
        split: semit::Split::Two,
        ..semit::Opts::default()
    };
    let mut img = semit::build_with(o, syms);
    let n = 40;
    // A `__kflagstab` after the CRCs, one byte per entry of both tables, bit 0 set on every third.
    let flags: Vec<u8> = (0..n).map(|j| u8::from(j % 3 == 0)).collect();
    let at = img.kcrctab + 4 * n;
    img.bytes.splice(at..at, flags.clone());
    for i in 0..n {
        let f = img.ksymtab + 8 * i + 4;
        let d = i32::from_le_bytes(img.bytes[f..f + 4].try_into().unwrap()) + n as i32;
        img.bytes[f..f + 4].copy_from_slice(&d.to_le_bytes());
    }
    for off in [64 + 32, 64 + 40] {
        let v = u64::from_le_bytes(img.bytes[off..off + 8].try_into().unwrap()) + n as u64;
        img.bytes[off..off + 8].copy_from_slice(&v.to_le_bytes());
    }
    let image = KsymImage::from_vmlinux(&img.bytes, &Vmlinux::parse(&img.bytes).unwrap()).unwrap();
    let k = Ksymtab::search(&image).unwrap();
    assert_eq!(k.tables().len(), 2);
    assert_eq!(
        k.tables()[1].flags,
        Some(k.tables()[0].flags.unwrap() + k.tables()[0].count)
    );
    let got: Vec<Option<bool>> = k.exports().map(|e| e.gpl_only).collect();
    let want: Vec<Option<bool>> = flags.iter().map(|&f| Some(f & 1 != 0)).collect();
    assert_eq!(got, want);
}

fn abs2_options() -> semit::Opts {
    semit::Opts {
        shape: semit::Shape::Abs2,
        crcs: semit::Crcs::None,
        split: semit::Split::One,
        ..semit::Opts::default()
    }
}

/// `symbols` and `extra` more, with names that sort after the others.
fn many_symbols(extra: usize) -> Vec<semit::Sym> {
    let mut syms = semit::symbols(semit::BASE64);
    for i in 0..extra {
        syms.push(semit::Sym {
            name: format!("zz_{i:04}"),
            ns: None,
            gpl: false,
            value: semit::BASE64 + 0x1000 + 4 * i as u64,
            crc: 1,
        });
    }
    syms
}

fn search_bytes(bytes: &[u8]) -> Ksymtab<'_> {
    let image = KsymImage::from_vmlinux(bytes, &Vmlinux::parse(bytes).unwrap()).unwrap();
    // The reader borrows the bytes, not the image value.
    Ksymtab::search(&image).unwrap()
}

/// Five runs that touch one another, the first the longest, each ending where the next one's first name is
/// below its last: four are reported (`MAX_TABLES`), the fifth is left out, and the search does not index past
/// the array.
#[test]
fn ksymtab_five_touching_runs_report_four_tables() {
    let mut img = semit::build_with(abs2_options(), many_symbols(1));
    let (at, size) = (img.ksymtab, 16);
    let orig = img.bytes[at..at + 41 * size].to_vec();
    // Entry `r + 5 * i` is the i'th of run r: names rise inside a run and fall between runs. Run 0 has nine.
    let mut slot = 0;
    for r in 0..5 {
        for i in 0..(if r == 0 { 9 } else { 8 }) {
            let to = at + slot * size;
            let from = (r + 5 * i) * size;
            img.bytes[to..to + size].copy_from_slice(&orig[from..from + size]);
            slot += 1;
        }
    }
    assert_eq!(slot, 41);
    let k = search_bytes(&img.bytes);
    assert_eq!(k.tables().len(), 4);
    assert_eq!(k.tables()[0].offset, at);
    assert_eq!(k.tables()[0].count, 9);
    assert_eq!(k.len(), 9 + 3 * 8);
}

/// Only the longest runs of a layout are kept, 32 of them. A run that is no longer than the shortest one kept is
/// not kept: 33 runs of eight, the last touching the 32nd, leave the 32nd with no table after it.
#[test]
fn ksymtab_a_run_no_longer_than_the_shortest_kept_is_dropped() {
    let mut img = semit::build_with(abs2_options(), many_symbols(300));
    let (at, size) = (img.ksymtab, 16);
    let orig = img.bytes[at..at + 340 * size].to_vec();
    let sorted = |g: usize, i: usize| &orig[(8 * g + i) * size..(8 * g + i + 1) * size];
    img.bytes[at..at + 340 * size].fill(0);
    let mut slot = 0;
    // 32 runs, a zero entry after each so that none touches the next, then a 33rd that touches the 32nd and
    // starts again at a lower name.
    for g in 0..32 {
        for i in 0..8 {
            let to = at + slot * size;
            img.bytes[to..to + size].copy_from_slice(sorted(g, i));
            slot += 1;
        }
        if g < 31 {
            slot += 1;
        }
    }
    for i in 0..8 {
        let to = at + slot * size;
        img.bytes[to..to + size].copy_from_slice(sorted(0, i));
        slot += 1;
    }
    let k = search_bytes(&img.bytes);
    assert_eq!(k.tables().len(), 1);
    assert_eq!(k.tables()[0].count, 8);
}
