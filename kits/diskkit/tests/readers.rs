//! `read_mbr` and `read_apm`: readers that pull their own sectors from a `ByteSource` (`core.hostile`, `part.slice`).
//!
//! Every image below is hand-built from `docs/sources.md`; none comes from a real disk. The MBR byte order
//! (little-endian) is from util-linux code and an `sfdisk`-written image, the extended-partition rules are from
//! secondary sources, and the APM byte order (big-endian) and `sbSIGWord` ($4552) are from Apple's
//! `IOApplePartitionScheme` source (`docs/sources.md`); no Apple-written image has been read.

use core::cell::Cell;
use diskkit::mbr::ExtendedError;
use diskkit::part::{self, ByteRange};
use diskkit::readers::{Caps, ReadError, read_apm, read_mbr};
use diskkit::source::{self, ByteSource};
use diskkit::{apm, mbr};

const DISK_BLOCKS: usize = 64;

fn r(offset: u64, len: u64) -> ByteRange {
    ByteRange { offset, len }
}

fn blank_sector(img: &mut [u8], lba: usize) {
    img[lba * 512 + 510] = 0x55;
    img[lba * 512 + 511] = 0xAA;
}

/// Record `slot` of the sector at `lba` (offset 446 + 16 * slot; Tables 5.1 and 5.2).
fn put(img: &mut [u8], lba: usize, slot: usize, os_type: u8, start: u32, size: u32) {
    let o = lba * 512 + 446 + 16 * slot;
    img[o + 4] = os_type;
    img[o + 8..o + 12].copy_from_slice(&start.to_le_bytes());
    img[o + 12..o + 16].copy_from_slice(&size.to_le_bytes());
}

/// 64 blocks; primary 0 = blocks 1..5 (0x83), primary 1 = extended (0x05) at blocks 8..56 holding three EBRs.
/// EBRs at 8, 20 and 32: record 1 is relative to its own EBR, the link relative to the extended start (8).
fn mbr_image(with_extended: bool) -> Vec<u8> {
    let mut img = vec![0u8; DISK_BLOCKS * 512];
    blank_sector(&mut img, 0);
    img[440..444].copy_from_slice(&[1, 2, 3, 4]);
    put(&mut img, 0, 0, 0x83, 1, 4);
    if with_extended {
        put(&mut img, 0, 1, 0x05, 8, 48);
        for (lba, os, link) in [(8, 0x83, Some(12)), (20, 0x83, Some(24)), (32, 0x07, None)] {
            blank_sector(&mut img, lba);
            put(&mut img, lba, 0, os, 2, 4);
            if let Some(rel) = link {
                put(&mut img, lba, 1, 0x05, rel, 10);
            }
        }
    }
    img
}

fn be_entry(img: &mut [u8], lba: usize, map: u32, start: u32, count: u32, name: &str, ty: &str) {
    let o = lba * 512;
    img[o..o + 2].copy_from_slice(&0x504Du16.to_be_bytes());
    img[o + 4..o + 8].copy_from_slice(&map.to_be_bytes());
    img[o + 8..o + 12].copy_from_slice(&start.to_be_bytes());
    img[o + 12..o + 16].copy_from_slice(&count.to_be_bytes());
    img[o + 16..o + 16 + name.len()].copy_from_slice(name.as_bytes());
    img[o + 48..o + 48 + ty.len()].copy_from_slice(ty.as_bytes());
}

/// 64 blocks; block 0 a Driver Descriptor Record, blocks 1..=3 the map: the map itself, `Apple_HFS`, `Apple_Free`.
fn apm_image() -> Vec<u8> {
    let mut img = vec![0u8; DISK_BLOCKS * 512];
    img[0..2].copy_from_slice(&0x4552u16.to_be_bytes());
    img[2..4].copy_from_slice(&512u16.to_be_bytes());
    img[4..8].copy_from_slice(&64u32.to_be_bytes());
    be_entry(&mut img, 1, 3, 1, 3, "Apple", "Apple_partition_map");
    be_entry(&mut img, 2, 3, 4, 20, "Main", "Apple_HFS");
    be_entry(&mut img, 3, 3, 24, 40, "", "Apple_Free");
    img
}

/// A source over bytes that counts every read.
struct Counting<'a> {
    data: &'a [u8],
    reads: Cell<u32>,
}

impl<'a> Counting<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            reads: Cell::new(0),
        }
    }
}

impl ByteSource for Counting<'_> {
    fn len(&self) -> u64 {
        self.data.len() as u64
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), source::Error> {
        self.reads.set(self.reads.get() + 1);
        self.data.read_at(offset, buf)
    }
}

#[test]
fn mbr_primary_only() {
    let img = mbr_image(false);
    let t = read_mbr(&img[..], Caps::default()).unwrap();
    assert_eq!(t.disk_signature, [1, 2, 3, 4]);
    assert_eq!(t.primaries.len(), 1);
    assert_eq!(t.primaries[0].entry.index, 0);
    assert_eq!(t.primaries[0].range, r(512, 4 * 512));
    assert_eq!(t.logicals.len(), 0);
}

#[test]
fn mbr_three_link_extended_chain() {
    let img = mbr_image(true);
    let src = Counting::new(&img);
    let t = read_mbr(&src, Caps::default()).unwrap();
    assert_eq!(t.primaries.len(), 2);
    assert_eq!(t.primaries[1].range, r(8 * 512, 48 * 512));
    // 8 + 2, 20 + 2, 32 + 2 blocks, 4 blocks each.
    assert_eq!(
        t.logicals,
        [
            r(10 * 512, 4 * 512),
            r(22 * 512, 4 * 512),
            r(34 * 512, 4 * 512)
        ]
    );
    // Block 0 plus exactly three EBRs.
    assert_eq!(src.reads.get(), 4);
}

mod common;

/// 200-block disk: one extended primary at blocks 10..160, then EBR sectors at the given absolute LBAs, each as
/// `(ebr_lba, logical (rel_start, size), link (abs lba, size))`. Hand-built from docs/sources.md (second pass): record 1
/// is relative to its EBR, record 2 to the extended partition start. The overlap rule itself is this project's own.
/// One EBR of [`ext_image`]: its LBA, record 1 `(relative start, size)` and the link `(absolute LBA, size)`.
type Ebr = (u64, Option<(u32, u32)>, Option<(u64, u32)>);

fn ext_image(ebrs: &[Ebr]) -> Vec<u8> {
    let mut d = vec![0u8; 512 * 200];
    let mut m = common::blank_mbr();
    common::put_record(&mut m, 0, 0x05, 10, 150);
    d[..512].copy_from_slice(&m);
    for &(lba, logical, link) in ebrs {
        let mut e = common::blank_mbr();
        if let Some((rel, size)) = logical {
            common::put_record(&mut e, 0, 0x83, rel, size);
        }
        if let Some((abs, size)) = link {
            common::put_record(&mut e, 1, 0x05, u32::try_from(abs - 10).unwrap(), size);
        }
        let o = usize::try_from(lba).unwrap() * 512;
        d[o..o + 512].copy_from_slice(&e);
    }
    d
}

fn ext_err(img: &[u8]) -> Result<Vec<ByteRange>, ReadError> {
    read_mbr(img, Caps::default()).map(|t| t.logicals)
}

#[test]
fn mbr_overlapping_logicals_are_refused() {
    use diskkit::mbr::ExtendedError::{LogicalCoversEbr, LogicalOverlap};
    let bad = |e| Err(ReadError::Extended(e));
    // Every case is two EBRs, at blocks 10 and 30, each holding one logical partition `(relative start, size)`; the
    // first links to the second.
    let two = |a: (u32, u32), b: (u32, u32)| {
        ext_err(&ext_image(&[
            (10, Some(a), Some((30, 20))),
            (30, Some(b), None),
        ]))
    };
    // Disjoint: 11..16 and 31..36. Adjacent: 11..30 ends where the EBR at 30 begins, and 31..36 follows it.
    assert_eq!(
        two((1, 5), (1, 5)),
        Ok(vec![r(11 * 512, 5 * 512), r(31 * 512, 5 * 512)])
    );
    assert!(two((1, 19), (1, 5)).is_ok());
    // Adjacent logicals with no EBR between: 31..36 (from EBR 10) and 36..41 (from EBR 30).
    assert!(two((21, 5), (6, 5)).is_ok());
    // Chain order is not block order: the later logical lies wholly before the earlier one (31..34, then 35..40).
    assert!(two((25, 5), (1, 3)).is_ok());
    // Logicals that skip over the later EBR but share blocks: identical, nested both ways, partial both ways.
    assert_eq!(two((21, 5), (1, 5)), bad(LogicalOverlap)); // 31..36 twice
    assert_eq!(two((21, 15), (5, 5)), bad(LogicalOverlap)); // 31..46 holds 35..40
    assert_eq!(two((25, 5), (1, 15)), bad(LogicalOverlap)); // 35..40 inside 31..46
    assert_eq!(two((21, 10), (6, 10)), bad(LogicalOverlap)); // 31..41, 36..46
    assert_eq!(two((25, 5), (1, 8)), bad(LogicalOverlap)); // 35..40, 31..39: later in the chain, lower start
    assert_eq!(two((21, 5), (5, 5)), bad(LogicalOverlap)); // 31..36, 35..40: one shared block
    // A logical that covers an EBR sector and nothing else: 11..31 holds the EBR at 30 (own EBR at 10 excluded).
    assert_eq!(two((1, 20), (6, 5)), bad(LogicalCoversEbr));
    // A logical that starts on its own EBR sector.
    assert_eq!(
        ext_err(&ext_image(&[(10, Some((0, 5)), None)])),
        bad(LogicalCoversEbr)
    );
    // The covered EBR holds no logical itself, only a link onward.
    let img = ext_image(&[
        (10, Some((1, 20)), Some((30, 20))),
        (30, None, Some((50, 20))),
        (50, Some((1, 5)), None),
    ]);
    assert_eq!(ext_err(&img), bad(LogicalCoversEbr));
    // The same chain with the first logical one block shorter is accepted.
    let img = ext_image(&[
        (10, Some((1, 19)), Some((30, 20))),
        (30, None, Some((50, 20))),
        (50, Some((1, 5)), None),
    ]);
    assert_eq!(
        ext_err(&img),
        Ok(vec![r(11 * 512, 19 * 512), r(51 * 512, 5 * 512)])
    );
}

#[test]
fn apm_three_entries_with_free() {
    let img = apm_image();
    let t = read_apm(&img[..], Caps::default()).unwrap();
    let ddm = t.ddm.unwrap();
    assert_eq!((ddm.blk_size, ddm.blk_count, ddm.drvr_count), (512, 64, 0));
    assert_eq!(t.map_blocks, 3);
    // The map's own entry and Apple_HFS; Apple_Free is skipped.
    assert_eq!(t.partitions, [r(512, 3 * 512), r(4 * 512, 20 * 512)]);

    // The block-by-block reader agrees with the whole-buffer `apm::Map` on the same bytes.
    let map = apm::Map::parse(&img[512..], 512, 4096).unwrap();
    let via_map: Vec<_> = map
        .partitions()
        .map(|e| ByteRange::from_apm(&e.unwrap(), 512, img.len() as u64).unwrap())
        .collect();
    assert_eq!(t.partitions, via_map);
}

#[test]
fn apm_without_a_driver_descriptor_record_is_reported_not_required() {
    let mut img = apm_image();
    img[0] = 0;
    let t = read_apm(&img[..], Caps::default()).unwrap();
    assert_eq!(t.ddm, Err(apm::Error::BadDdmSignature));
    assert_eq!(t.partitions.len(), 2);
}

#[test]
fn apm_first_entry_bad_or_missing() {
    let mut img = apm_image();
    img[512] = 0;
    assert_eq!(
        read_apm(&img[..], Caps::default()),
        Err(ReadError::Apm(apm::Error::BadSignature))
    );
    let mut img = apm_image();
    img[512 + 4..512 + 8].copy_from_slice(&0u32.to_be_bytes());
    assert_eq!(
        read_apm(&img[..], Caps::default()),
        Err(ReadError::Apm(apm::Error::ZeroMapSize))
    );
}

#[test]
fn apm_later_entry_with_other_map_size_is_refused() {
    let mut img = apm_image();
    img[2 * 512 + 4..2 * 512 + 8].copy_from_slice(&2u32.to_be_bytes());
    assert_eq!(
        read_apm(&img[..], Caps::default()),
        Err(ReadError::Apm(apm::Error::MapSizeMismatch))
    );
}

#[test]
fn apm_partition_past_end_is_a_range_error() {
    let mut img = apm_image();
    // Apple_HFS: 20 blocks -> 2000 blocks.
    img[2 * 512 + 12..2 * 512 + 16].copy_from_slice(&2000u32.to_be_bytes());
    assert_eq!(
        read_apm(&img[..], Caps::default()),
        Err(ReadError::Range(part::Error::PastEnd))
    );
}

#[test]
fn truncation_sweep_mbr() {
    let img = mbr_image(true);
    // The last primary ends at block 56 and the last EBR is at block 33 (< 56): the table is readable from 56 blocks.
    for len in 0..=img.len() {
        let got = read_mbr(&img[..len], Caps::default());
        if len >= 56 * 512 {
            assert!(got.is_ok(), "len {len}: {got:?}");
        } else {
            assert!(got.is_err(), "len {len} must not read: {got:?}");
        }
    }
}

#[test]
fn truncation_sweep_apm() {
    let img = apm_image();
    // Apple_HFS ends at block 24.
    for len in 0..=img.len() {
        let got = read_apm(&img[..len], Caps::default());
        if len >= 24 * 512 {
            assert!(got.is_ok(), "len {len}: {got:?}");
        } else {
            assert!(got.is_err(), "len {len} must not read: {got:?}");
        }
    }
}

/// Whatever a flipped bit does, the reader returns, and every range it reports lies inside the source.
fn assert_inside(len: u64, ranges: impl Iterator<Item = ByteRange>) {
    for rg in ranges {
        assert!(rg.offset.checked_add(rg.len).is_some_and(|e| e <= len));
    }
}

#[test]
fn bit_flip_sweep_never_panics() {
    let mbr_img = mbr_image(true);
    let apm_img = apm_image();
    let caps = Caps::default();
    // Every bit of every sector that carries structure.
    for (img, lbas) in [(&mbr_img, [0usize, 8, 20, 32]), (&apm_img, [0, 1, 2, 3])] {
        for lba in lbas {
            for bit in 0..512 * 8 {
                let mut m = img.clone();
                m[lba * 512 + bit / 8] ^= 1 << (bit % 8);
                let len = m.len() as u64;
                if let Ok(t) = read_mbr(&m[..], caps) {
                    assert_inside(len, t.primaries.iter().map(|p| p.range));
                    assert_inside(len, t.logicals.iter().copied());
                    assert!(t.logicals.len() <= caps.max_links);
                }
                if let Ok(t) = read_apm(&m[..], caps) {
                    assert_inside(len, t.partitions.iter().copied());
                }
            }
        }
    }
}

/// A source that claims to be enormous and cannot deliver a single byte.
struct LiesAboutLength {
    reads: Cell<u32>,
}

impl ByteSource for LiesAboutLength {
    fn len(&self) -> u64 {
        u64::MAX
    }
    fn read_at(&self, _offset: u64, _buf: &mut [u8]) -> Result<(), source::Error> {
        self.reads.set(self.reads.get() + 1);
        Err(source::Error::Source)
    }
}

#[test]
fn a_source_whose_len_lies_errors_after_one_read() {
    let s = LiesAboutLength {
        reads: Cell::new(0),
    };
    assert_eq!(
        read_mbr(&s, Caps::default()),
        Err(ReadError::Source(source::Error::Source))
    );
    assert_eq!(s.reads.get(), 1);
    assert_eq!(
        read_apm(&s, Caps::default()),
        Err(ReadError::Source(source::Error::Source))
    );
    assert_eq!(s.reads.get(), 2);
}

/// Claims `u64::MAX` bytes and synthesises, on demand, a valid MBR whose extended partition is a chain that never ends:
/// the EBR at block L has a logical partition and a link to block L + 1.
struct EndlessChain {
    reads: Cell<u32>,
}

impl ByteSource for EndlessChain {
    fn len(&self) -> u64 {
        u64::MAX
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), source::Error> {
        self.reads.set(self.reads.get() + 1);
        assert!(
            buf.len() == 512 && offset % 512 == 0,
            "only whole sectors are read"
        );
        let lba = offset / 512;
        let mut s = vec![0u8; 512];
        blank_sector(&mut s, 0);
        if lba == 0 {
            // Extended (0x0F) at block 1 for 0xFFFF_FFF0 blocks.
            put(&mut s, 0, 0, 0x0F, 1, 0xFFFF_FFF0);
        } else {
            let link = u32::try_from(lba).unwrap(); // relative to the extended start (1): absolute lba + 1
            put(&mut s, 0, 0, 0x83, 1, 1);
            put(&mut s, 0, 1, 0x05, link, 1);
        }
        buf.copy_from_slice(&s);
        Ok(())
    }
}

#[test]
fn endless_chain_stops_at_the_cap_with_bounded_reads() {
    for max_links in [0usize, 1, 5, 128] {
        let s = EndlessChain {
            reads: Cell::new(0),
        };
        let caps = Caps {
            max_links,
            ..Caps::default()
        };
        assert_eq!(
            read_mbr(&s, caps),
            Err(ReadError::Extended(ExtendedError::TooManyLinks))
        );
        // Block 0 plus exactly `max_links` EBRs, no more.
        assert_eq!(s.reads.get() as usize, 1 + max_links);
    }
}

#[test]
fn mbr_link_cap_hit_on_a_real_chain() {
    let img = mbr_image(true);
    let caps = Caps {
        max_links: 2,
        ..Caps::default()
    };
    let src = Counting::new(&img);
    assert_eq!(
        read_mbr(&src, caps),
        Err(ReadError::Extended(ExtendedError::TooManyLinks))
    );
    assert_eq!(src.reads.get(), 3);
    // Exactly enough is fine.
    let caps = Caps {
        max_links: 3,
        ..Caps::default()
    };
    assert_eq!(read_mbr(&img[..], caps).unwrap().logicals.len(), 3);
}

#[test]
fn apm_map_size_cap_is_checked_before_reading_the_map() {
    let img = apm_image();
    let src = Counting::new(&img);
    let caps = Caps {
        max_apm_blocks: 2,
        ..Caps::default()
    };
    assert_eq!(
        read_apm(&src, caps),
        Err(ReadError::Apm(apm::Error::MapTooLarge))
    );
    assert_eq!(src.reads.get(), 2, "block 0 and block 1 only");
}

#[test]
fn apm_map_larger_than_the_source_is_refused_before_reading_the_map() {
    // The first entry claims 4000 map blocks (under the cap) but the source holds 6 blocks.
    let mut img = vec![0u8; 6 * 512];
    be_entry(&mut img, 1, 4000, 1, 1, "", "Apple_HFS");
    let src = Counting::new(&img);
    assert_eq!(
        read_apm(&src, Caps::default()),
        Err(ReadError::Apm(apm::Error::Truncated))
    );
    assert_eq!(src.reads.get(), 2);
}

#[test]
fn a_huge_map_count_on_a_lying_source_is_still_capped() {
    // 0xFFFF_FFFF blocks announced; the source says it is enormous. The cap refuses it after two reads.
    struct Huge(Cell<u32>);
    impl ByteSource for Huge {
        fn len(&self) -> u64 {
            u64::MAX
        }
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), source::Error> {
            self.0.set(self.0.get() + 1);
            buf.fill(0);
            if offset == 512 {
                let mut e = vec![0u8; 8 * 512];
                be_entry(&mut e, 0, u32::MAX, 1, 1, "", "Apple_HFS");
                buf.copy_from_slice(&e[..512]);
            }
            Ok(())
        }
    }
    let s = Huge(Cell::new(0));
    assert_eq!(
        read_apm(&s, Caps::default()),
        Err(ReadError::Apm(apm::Error::MapTooLarge))
    );
    assert_eq!(s.0.get(), 2);
}

#[test]
fn mbr_errors_are_wrapped() {
    let mut img = mbr_image(false);
    img[511] = 0;
    assert_eq!(
        read_mbr(&img[..], Caps::default()),
        Err(ReadError::Mbr(mbr::Error::BadSignature))
    );
    assert_eq!(
        read_mbr(&img[..100], Caps::default()),
        Err(ReadError::Source(source::Error::OutOfRange {
            offset: 0,
            len: 512
        }))
    );
}

#[test]
fn mbr_record_past_the_source_end_is_reported_by_validation() {
    // The extended record (index 1) ends at block 56; the source holds 40 blocks.
    let img = mbr_image(true);
    assert_eq!(
        read_mbr(&img[..40 * 512], Caps::default()),
        Err(ReadError::Mbr(mbr::Error::PastEnd { index: 1 }))
    );
}

/// `read_gpt` and `read_gpt_probing` (`core.hostile`, `gpt.blocksize`, `gpt.backup`). Every image is hand-built from
/// `docs/sources.md` (UEFI 2.10 Tables 5.5 and 5.6 offsets, 5.3.2 placement); the CRC is the independent bit-by-bit
/// reference below, not the crate's table. Little-endian and the zlib CRC variant are as settled by the real-image
/// check in `docs/sources.md`.
mod gpt_reads {
    use super::Counting;
    use core::cell::Cell;
    use diskkit::gpt::{Error as GptError, Used};
    use diskkit::probe::BlockSize;
    use diskkit::readers::{
        Caps, GptCaps, ReadError, read_apm, read_gpt, read_gpt_probing, read_mbr,
    };
    use diskkit::source::{self, ByteSource};

    const ESP: [u8; 16] = [
        0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11, 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9,
        0x3B,
    ];

    /// Bit-by-bit CRC-32 (reflected 0xEDB88320, init and final XOR 0xFFFFFFFF), independent of the crate's table
    /// (the same reference as `tests/gpt.rs`).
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

    fn put(buf: &mut [u8], off: usize, bytes: &[u8]) {
        buf[off..off + bytes.len()].copy_from_slice(bytes);
    }

    /// A used 128-byte entry from `start` to `end` inclusive.
    fn entry(start: u64, end: u64, tag: u8) -> Vec<u8> {
        let mut e = vec![0u8; 128];
        put(&mut e, 0, &ESP);
        put(&mut e, 16, &[tag; 16]);
        put(&mut e, 32, &start.to_le_bytes());
        put(&mut e, 40, &end.to_le_bytes());
        e
    }

    /// Where the pieces of a [`disk`] sit, in blocks.
    #[derive(Clone, Copy)]
    struct Layout {
        bs: usize,
        total: usize,
        count: u32,
        first: u64,
        last_usable: u64,
        backup_array: u64,
        last: u64,
    }

    fn layout(bs: usize, total: usize, count: u32) -> Layout {
        let abl = (count as usize * 128).div_ceil(bs) as u64;
        let last = total as u64 - 1;
        Layout {
            bs,
            total,
            count,
            first: 2 + abl,
            last_usable: last - abl - 1,
            backup_array: last - abl,
            last,
        }
    }

    /// Write a header (own CRCs) at block `my`, with its array at `array_lba`.
    fn header(img: &mut [u8], l: Layout, my: u64, alt: u64, array_lba: u64, array_crc: u32) {
        let o = usize::try_from(my).unwrap() * l.bs;
        let b = &mut img[o..o + l.bs];
        put(b, 0, b"EFI PART");
        put(b, 8, &0x0001_0000u32.to_le_bytes());
        put(b, 12, &92u32.to_le_bytes());
        put(b, 24, &my.to_le_bytes());
        put(b, 32, &alt.to_le_bytes());
        put(b, 40, &l.first.to_le_bytes());
        put(b, 48, &l.last_usable.to_le_bytes());
        put(b, 56, &[0x11; 16]);
        put(b, 72, &array_lba.to_le_bytes());
        put(b, 80, &l.count.to_le_bytes());
        put(b, 84, &128u32.to_le_bytes());
        put(b, 88, &array_crc.to_le_bytes());
        put(b, 16, &[0; 4]);
        let crc = crc_reference(&b[..92]);
        put(b, 16, &crc.to_le_bytes());
    }

    /// A GPT disk: block 1 the primary header, its array at block 2, the backup array and header at the end. The
    /// `entries` fill the array from slot 0.
    fn disk_with(l: Layout, entries: &[Vec<u8>]) -> Vec<u8> {
        let mut img = vec![0u8; l.total * l.bs];
        let mut array = vec![0u8; l.count as usize * 128];
        for (i, e) in entries.iter().enumerate() {
            put(&mut array, i * 128, e);
        }
        let crc = crc_reference(&array);
        put(&mut img, 2 * l.bs, &array);
        put(
            &mut img,
            usize::try_from(l.backup_array).unwrap() * l.bs,
            &array,
        );
        header(&mut img, l, 1, l.last, 2, crc);
        header(&mut img, l, l.last, 1, l.backup_array, crc);
        img
    }

    /// Two used entries: `first..=first+2` and `first+4..=first+6`.
    fn disk(l: Layout) -> Vec<u8> {
        disk_with(
            l,
            &[
                entry(l.first, l.first + 2, 0x21),
                entry(l.first + 4, l.first + 6, 0x22),
            ],
        )
    }

    /// 80 blocks of 512 bytes with the 16,384-byte array (128 entries), the shape Windows writes.
    fn full_512() -> Layout {
        layout(512, 80, 128)
    }
    /// 24 blocks of 4096 bytes with the same 16,384-byte array.
    fn full_4096() -> Layout {
        layout(4096, 24, 128)
    }
    /// A small disk (4 entries, 16 blocks) for sweeps.
    fn small(bs: usize) -> Layout {
        layout(bs, 16, 4)
    }

    fn damage_primary_header(img: &mut [u8], l: Layout) {
        img[l.bs + 40] ^= 1; // FirstUsableLBA: the header CRC no longer matches
    }
    fn damage_backup_header(img: &mut [u8], l: Layout) {
        img[usize::try_from(l.last).unwrap() * l.bs + 40] ^= 1;
    }

    fn expected_ranges(l: Layout) -> [(u64, u64); 2] {
        let b = l.bs as u64;
        [(l.first * b, 3 * b), (l.first * b + 4 * b, 3 * b)]
    }

    #[test]
    fn both_copies_valid_at_512_and_4096() {
        for l in [full_512(), full_4096()] {
            let img = disk(l);
            let t = read_gpt(&img[..], l.bs, GptCaps::default()).unwrap();
            assert_eq!(t.used, Used::Primary, "bs {}", l.bs);
            assert_eq!(t.agree, Some(true));
            assert_eq!((t.primary_fault, t.backup_fault), (None, None));
            assert_eq!(t.header.my_lba, 1);
            let got: Vec<_> = t
                .partitions
                .iter()
                .map(|(_, r)| (r.offset, r.len))
                .collect();
            assert_eq!(got, expected_ranges(l));
            assert_eq!(
                t.partitions[0].0.unique_guid,
                diskkit::Guid::from_bytes([0x21; 16])
            );
        }
    }

    #[test]
    fn primary_damaged_uses_the_backup() {
        for l in [full_512(), full_4096()] {
            // Header damage and array damage are both refused through the CRCs.
            let mut a = disk(l);
            damage_primary_header(&mut a, l);
            let mut b = disk(l);
            b[2 * l.bs + 5] ^= 0x80;
            for img in [a, b] {
                let t = read_gpt(&img[..], l.bs, GptCaps::default()).unwrap();
                assert_eq!(t.used, Used::BackupOnly, "bs {}", l.bs);
                assert_eq!(t.agree, None);
                assert!(t.primary_fault.is_some());
                assert_eq!(t.backup_fault, None);
                assert_eq!(t.header.my_lba, l.last);
                let got: Vec<_> = t
                    .partitions
                    .iter()
                    .map(|(_, r)| (r.offset, r.len))
                    .collect();
                assert_eq!(got, expected_ranges(l));
            }
        }
    }

    /// Rewrites the primary header and array so `LastUsableLBA` is `last_usable` and entry 0 ends at `end0`, with valid
    /// CRCs: the primary then describes entries that need not lie on the disk. The backup is untouched.
    fn primary_claiming(l: Layout, last_usable: u64, end0: u64) -> Vec<u8> {
        let mut img = disk(l);
        let mut array = vec![0u8; l.count as usize * 128];
        put(&mut array, 0, &entry(l.first, end0, 0x21));
        put(&mut array, 128, &entry(l.first + 4, l.first + 6, 0x22));
        let crc = crc_reference(&array);
        put(&mut img, 2 * l.bs, &array);
        header(&mut img, Layout { last_usable, ..l }, 1, l.last, 2, crc);
        img
    }

    #[test]
    fn a_primary_whose_usable_range_leaves_the_disk_gives_way_to_the_backup() {
        // UEFI 5.3.1/5.3.2 (docs/sources.md, 2026-12-16): the backup array lies after LastUsableLBA and before the
        // backup header, so LastUsableLBA <= last - 2 for either copy. Hand-built images. Before the check, the
        // primary was chosen and its entry running past the disk failed the whole read with Range(PastEnd).
        for l in [full_512(), full_4096()] {
            for last_usable in [l.last - 1, l.last, l.last + 40, u64::MAX] {
                let img = primary_claiming(l, last_usable, last_usable.min(l.last + 20));
                let t = read_gpt(&img[..], l.bs, GptCaps::default()).unwrap();
                assert_eq!(t.used, Used::BackupOnly, "bs {} lu {last_usable}", l.bs);
                assert_eq!(
                    t.primary_fault,
                    Some(GptError::LastUsableOutOfRange),
                    "bs {} lu {last_usable}",
                    l.bs
                );
                assert_eq!(t.backup_fault, None);
                let got: Vec<_> = t
                    .partitions
                    .iter()
                    .map(|(_, r)| (r.offset, r.len))
                    .collect();
                assert_eq!(got, expected_ranges(l));
            }
            // The largest value that still leaves one block for the backup array is accepted by the check.
            let img = primary_claiming(l, l.last - 2, l.first + 2);
            let t = read_gpt(&img[..], l.bs, GptCaps::default()).unwrap();
            assert_eq!(t.used, Used::Primary, "bs {}", l.bs);
            assert_eq!(t.primary_fault, None);
        }
        // Both copies claiming it: no valid GPT, not a range error.
        let l = full_512();
        let mut img = primary_claiming(l, l.last - 1, l.first + 2);
        let bo = usize::try_from(l.last).unwrap() * l.bs;
        img[bo + 48..bo + 56].copy_from_slice(&(l.last - 1).to_le_bytes());
        let mut hdr = img[bo..bo + l.bs].to_vec();
        super::common::seal_header(&mut hdr);
        img[bo..bo + l.bs].copy_from_slice(&hdr);
        assert_eq!(
            read_gpt(&img[..], l.bs, GptCaps::default()).unwrap_err(),
            ReadError::Gpt(GptError::NoValidGpt)
        );
    }

    #[test]
    fn backup_damaged_uses_the_primary() {
        for l in [full_512(), full_4096()] {
            let mut img = disk(l);
            damage_backup_header(&mut img, l);
            let t = read_gpt(&img[..], l.bs, GptCaps::default()).unwrap();
            assert_eq!(t.used, Used::PrimaryOnly);
            assert!(t.backup_fault.is_some());
            assert_eq!(t.partitions.len(), 2);
        }
    }

    #[test]
    fn a_primary_that_does_not_parse_still_lets_the_backup_win() {
        let l = full_512();
        let mut img = disk(l);
        img[l.bs..l.bs + 8].copy_from_slice(b"NOT GPT!");
        let t = read_gpt(&img[..], 512, GptCaps::default()).unwrap();
        assert_eq!(t.used, Used::BackupOnly);
        assert_eq!(t.primary_fault, Some(GptError::BadSignature));
    }

    #[test]
    fn both_damaged_is_no_valid_gpt() {
        for l in [full_512(), full_4096()] {
            let mut img = disk(l);
            damage_primary_header(&mut img, l);
            damage_backup_header(&mut img, l);
            assert_eq!(
                read_gpt(&img[..], l.bs, GptCaps::default()),
                Err(ReadError::Gpt(GptError::NoValidGpt))
            );
        }
        // Nothing at all, and a disk too short to hold two blocks.
        assert_eq!(
            read_gpt(&[0u8; 8192][..], 512, GptCaps::default()),
            Err(ReadError::Gpt(GptError::NoValidGpt))
        );
        assert!(read_gpt(&[0u8; 700][..], 512, GptCaps::default()).is_err());
        assert!(read_gpt(&[][..], 4096, GptCaps::default()).is_err());
    }

    #[test]
    fn other_block_sizes_are_refused() {
        let img = disk(full_512());
        for bs in [0usize, 1, 256, 511, 513, 1024, 2048, 4095, 8192] {
            assert_eq!(
                read_gpt(&img[..], bs, GptCaps::default()),
                Err(ReadError::BlockSize(bs))
            );
        }
    }

    #[test]
    fn overlapping_entries_in_the_chosen_copy_are_an_error() {
        let l = full_512();
        let img = disk_with(
            l,
            &[
                entry(l.first, l.first + 5, 0x21),
                entry(l.first + 5, l.first + 9, 0x22),
            ],
        );
        assert_eq!(
            read_gpt(&img[..], 512, GptCaps::default()),
            Err(ReadError::Gpt(GptError::Overlap {
                first: 0,
                second: 1
            }))
        );
    }

    #[test]
    fn an_entry_outside_the_usable_range_is_an_error() {
        let l = full_512();
        let img = disk_with(l, &[entry(l.first, l.last_usable + 1, 0x21)]);
        assert!(matches!(
            read_gpt(&img[..], 512, GptCaps::default()),
            Err(ReadError::Gpt(_))
        ));
    }

    /// A source that claims `u64::MAX` bytes, serves nothing past `real`, and counts reads.
    struct Liar<'a> {
        real: &'a [u8],
        reads: Cell<u32>,
        fail_all: bool,
    }

    impl ByteSource for Liar<'_> {
        fn len(&self) -> u64 {
            u64::MAX
        }
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), source::Error> {
            self.reads.set(self.reads.get() + 1);
            if self.fail_all {
                return Err(source::Error::Source);
            }
            self.real.read_at(offset, buf)
        }
    }

    #[test]
    fn a_lying_source_errors_after_a_bounded_number_of_reads() {
        let l = full_512();
        let img = disk(l);
        for bs in [512, 4096] {
            for fail_all in [true, false] {
                let src = Liar {
                    real: &img,
                    reads: Cell::new(0),
                    fail_all,
                };
                let got = read_gpt(&src, bs, GptCaps::default());
                assert!(matches!(got, Err(ReadError::Source(_))), "{got:?}");
                // Two headers and at most two arrays, however large the claimed length.
                assert!(src.reads.get() <= 4, "{} reads", src.reads.get());
            }
        }
        // The probing reader fails on the prefix read.
        let src = Liar {
            real: &img,
            reads: Cell::new(0),
            fail_all: true,
        };
        assert!(matches!(
            read_gpt_probing(&src, GptCaps::default()),
            Err(ReadError::Source(_))
        ));
        assert_eq!(src.reads.get(), 1);
        // The same lie through the other readers is also bounded.
        assert!(read_mbr(&src, Caps::default()).is_err());
        assert!(read_apm(&src, Caps::default()).is_err());
    }

    /// Both headers rewritten (with valid CRCs) to claim `count` entries of `size` bytes.
    fn claiming(l: Layout, count: u32, size: u32) -> Vec<u8> {
        let mut img = disk(l);
        for at in [1, l.last] {
            let o = usize::try_from(at).unwrap() * l.bs;
            put(&mut img, o + 80, &count.to_le_bytes());
            put(&mut img, o + 84, &size.to_le_bytes());
            put(&mut img, o + 16, &[0; 4]);
            let crc = crc_reference(&img[o..o + 92]);
            put(&mut img, o + 16, &crc.to_le_bytes());
        }
        img
    }

    #[test]
    fn an_enormous_entry_count_is_rejected_before_the_array_read() {
        let l = full_512();
        for (count, size) in [
            (u32::MAX, 128),
            (u32::MAX, 1 << 30),
            (1 << 31, 4096),
            (0x0200_0000, 128),
            (1, 3),
        ] {
            let img = claiming(l, count, size);
            let src = Counting::new(&img);
            let got = read_gpt(&src, 512, GptCaps::default());
            assert_eq!(
                got,
                Err(ReadError::Gpt(GptError::NoValidGpt)),
                "{count} {size}"
            );
            // Only the two header blocks were read.
            assert_eq!(src.reads.get(), 2, "{count} {size}");
        }
    }

    #[test]
    fn the_cap_is_checked_before_the_array_read() {
        let l = full_512();
        let img = disk(l);
        // 16,384 bytes of array, inside the source, over a 16,383-byte cap: refused with no array read.
        let src = Counting::new(&img);
        let caps = GptCaps {
            max_array_bytes: 16_383,
        };
        assert_eq!(
            read_gpt(&src, 512, caps),
            Err(ReadError::Gpt(GptError::NoValidGpt))
        );
        assert_eq!(src.reads.get(), 2);
        // At exactly the cap it is read (two headers, two arrays).
        let src = Counting::new(&img);
        let caps = GptCaps {
            max_array_bytes: 16_384,
        };
        assert!(read_gpt(&src, 512, caps).is_ok());
        assert_eq!(src.reads.get(), 4);
        assert_eq!(GptCaps::default().max_array_bytes, 1 << 20);
    }

    #[test]
    fn an_array_that_runs_past_the_source_is_not_read() {
        // 1000 entries (128,000 bytes) is under the default cap but longer than the 40,960-byte source.
        let l = full_512();
        let img = claiming(l, 1000, 128);
        let src = Counting::new(&img);
        assert_eq!(
            read_gpt(&src, 512, GptCaps::default()),
            Err(ReadError::Gpt(GptError::NoValidGpt))
        );
        assert_eq!(src.reads.get(), 2);
    }

    #[test]
    fn truncation_at_every_length_never_panics() {
        for bs in [512usize, 4096] {
            let l = small(bs);
            let img = disk(l);
            let full = read_gpt(&img[..], bs, GptCaps::default()).unwrap();
            assert_eq!(full.partitions.len(), 2);
            for len in 0..img.len() {
                // The primary's AlternateLBA names the last block of the full disk, and the backup is gone.
                let got = read_gpt(&img[..len], bs, GptCaps::default());
                assert!(got.is_err(), "bs {bs} len {len}: {got:?}");
            }
            // The same truncations through the probing reader.
            for len in (0..img.len()).step_by(61) {
                assert!(read_gpt_probing(&img[..len], GptCaps::default()).is_err());
            }
        }
    }

    #[test]
    fn bit_flips_in_header_and_array_never_panic_and_never_slip_through() {
        for bs in [512usize, 4096] {
            let l = small(bs);
            let img = disk(l);
            let base = read_gpt(&img[..], bs, GptCaps::default()).unwrap();
            let want: Vec<_> = base.partitions.iter().map(|(_, r)| *r).collect();
            let cases = [
                (bs, 0..92, Used::BackupOnly),
                (2 * bs, 0..256, Used::BackupOnly),
                (
                    usize::try_from(l.last).unwrap() * bs,
                    0..92,
                    Used::PrimaryOnly,
                ),
                (
                    usize::try_from(l.backup_array).unwrap() * bs,
                    0..256,
                    Used::PrimaryOnly,
                ),
            ];
            for (base_off, bytes, used) in cases {
                for i in bytes {
                    for bit in 0..8 {
                        let mut c = img.clone();
                        c[base_off + i] ^= 1 << bit;
                        let t = read_gpt(&c[..], bs, GptCaps::default()).unwrap_or_else(|e| {
                            panic!("bs {bs} off {base_off} byte {i} bit {bit}: {e}")
                        });
                        // Every byte there is under a CRC, so the damaged copy is refused and the other one used.
                        assert_eq!(t.used, used, "bs {bs} off {base_off} byte {i} bit {bit}");
                        let got: Vec<_> = t.partitions.iter().map(|(_, r)| *r).collect();
                        assert_eq!(got, want);
                        assert!(got.iter().all(|r| r.offset + r.len <= img.len() as u64));
                    }
                }
            }
        }
    }

    #[test]
    fn probing_picks_512_then_4096() {
        for l in [full_512(), full_4096()] {
            let img = disk(l);
            let (size, t) = read_gpt_probing(&img[..], GptCaps::default()).unwrap();
            assert_eq!(size.bytes(), l.bs);
            assert_eq!(t.partitions.len(), 2);
        }
        assert_eq!(
            read_gpt_probing(&disk(full_512())[..], GptCaps::default())
                .unwrap()
                .0,
            BlockSize::B512
        );
        // No header at LBA 1 at either size.
        assert_eq!(
            read_gpt_probing(&vec![0u8; 20000][..], GptCaps::default()),
            Err(ReadError::Gpt(GptError::NoValidGpt))
        );
        // A source shorter than the 8192-byte prefix is fine.
        assert!(read_gpt_probing(&[0u8; 100][..], GptCaps::default()).is_err());
        assert!(read_gpt_probing(&[][..], GptCaps::default()).is_err());
    }
}

/// The logical partition types and APM strings the readers carry (`MbrTable::logical_types`, `ApmTable::labels`).
mod labels {
    use super::{apm_image, be_entry, mbr_image};
    use diskkit::part::ByteRange;
    use diskkit::readers::{Caps, ReadError, read_apm, read_mbr, read_mbr_with_block_size};

    #[test]
    fn logical_types_run_parallel_to_logicals() {
        // The hand-built chain: types 0x83, 0x83 and 0x07 in the three EBRs.
        let img = mbr_image(true);
        let t = read_mbr(&img[..], Caps::default()).unwrap();
        assert_eq!(t.logical_types, [0x83, 0x83, 0x07]);
        assert_eq!(t.logicals.len(), t.logical_types.len());
        let t = read_mbr(&mbr_image(false)[..], Caps::default()).unwrap();
        assert_eq!(t.logical_types.len(), 0);
    }

    #[test]
    fn apm_labels_run_parallel_to_partitions() {
        let mut img = apm_image();
        let t = read_apm(&img[..], Caps::default()).unwrap();
        let got: Vec<_> = t.labels.iter().map(|l| (l.name(), l.type_name())).collect();
        // `Apple_Free` is skipped in both vectors.
        assert_eq!(
            got,
            [
                (&b"Apple"[..], &b"Apple_partition_map"[..]),
                (&b"Main"[..], &b"Apple_HFS"[..])
            ]
        );
        assert_eq!(t.labels.len(), t.partitions.len());

        // A free entry in the middle does not shift the labels, and a name filling all 32 bytes is kept whole.
        let long = "abcdefghijklmnopqrstuvwxyz012345";
        img[2 * 512..4 * 512].fill(0);
        be_entry(&mut img, 2, 3, 24, 40, "gap", "Apple_Free");
        be_entry(&mut img, 3, 3, 4, 20, long, "Apple_HFS");
        let t = read_apm(&img[..], Caps::default()).unwrap();
        assert_eq!(t.labels.len(), 2);
        assert_eq!(t.labels[1].name(), long.as_bytes());
        assert_eq!(t.labels[1].part_name, long.as_bytes());
        assert_eq!(t.labels[1].type_name(), b"Apple_HFS");
    }

    /// Bytes 440..512 of the only non-zero sectors of an 8 MiB image partitioned by `sfdisk` (util-linux 2.42.4, Arch
    /// Linux under WSL, 2026-12-13); every other byte of the image was zero. It was a plain file, made with
    /// `truncate -s 8M disk.img` and this script on `sfdisk --no-reread --no-tell-kernel disk.img`:
    ///
    /// ```text
    /// label: dos
    /// label-id: 0x1234abcd
    /// unit: sectors
    /// start=2048, size=2048, type=83
    /// start=4096, size=12288, type=f
    /// start=6144, size=2048, type=83
    /// start=10240, size=2048, type=82
    /// start=14336, size=1024, type=7
    /// ```
    const SFDISK_SECTORS: [(usize, &str); 4] = [
        (
            0,
            "cdab34120000002021008341010000080000000800000041\
             02000f050401001000000030000000000000000000000000\
             0000000000000000000000000000000000000000000055aa",
        ),
        (
            4096,
            "000000000000006122008382020000080000000800000082\
             030005c30300001000000010000000000000000000000000\
             0000000000000000000000000000000000000000000055aa",
        ),
        (
            8192,
            "00000000000000a2230082c30300000800000008000000c3\
             040005f3330000200000000c000000000000000000000000\
             0000000000000000000000000000000000000000000055aa",
        ),
        (
            12288,
            "00000000000000e3240007f3330000080000000400000000\
             000000000000000000000000000000000000000000000000\
             0000000000000000000000000000000000000000000055aa",
        ),
    ];

    #[test]
    fn sfdisk_written_logical_partitions() {
        let mut img = vec![0u8; 16384 * 512];
        for (lba, hex) in SFDISK_SECTORS {
            assert_eq!(hex.len(), 2 * 72, "sector {lba}");
            for i in 0..72 {
                img[lba * 512 + 440 + i] = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
            }
        }
        let t = read_mbr(&img[..], Caps::default()).unwrap();
        // What `sfdisk -d` printed for the same image.
        assert_eq!(t.disk_signature, 0x1234_abcd_u32.to_le_bytes());
        let at = |start: u64, size: u64| ByteRange {
            offset: start * 512,
            len: size * 512,
        };
        let primaries: Vec<_> = t
            .primaries
            .iter()
            .map(|p| (p.range, p.entry.record.os_type))
            .collect();
        assert_eq!(primaries, [(at(2048, 2048), 0x83), (at(4096, 12288), 0x0f)]);
        assert_eq!(
            t.logicals,
            [at(6144, 2048), at(10240, 2048), at(14336, 1024)]
        );
        assert_eq!(t.logical_types, [0x83, 0x82, 0x07]);
    }

    /// Bytes 440..512 of the only non-zero blocks of an 8 MiB image with **4096-byte logical sectors**, partitioned by
    /// `sfdisk` (util-linux 2.42.4, Arch Linux under WSL, 2026-12-19); every other byte of the image was zero. It was a
    /// plain file in a temporary directory, made with `truncate -s 8M disk.img` and this script on
    /// `sfdisk --sector-size 4096 --no-reread --no-tell-kernel disk.img`:
    ///
    /// ```text
    /// label: dos
    /// label-id: 0x1234abcd
    /// unit: sectors
    /// start=64, size=64, type=83
    /// start=128, size=1920, type=f
    /// start=192, size=128, type=83
    /// start=384, size=128, type=82
    /// start=576, size=64, type=7
    /// ```
    ///
    /// `sfdisk` placed the EBRs at blocks 128, 383 and 575 (4096-byte blocks); `sfdisk --sector-size 4096 -d` printed the
    /// five ranges asserted below.
    const SFDISK_4K_BLOCKS: [(usize, &str); 4] = [
        (
            0,
            "cdab34120000000102008302020040000000400000000002\
             03000f202000800000008007000000000000000000000000\
             0000000000000000000000000000000000000000000055aa",
        ),
        (
            128,
            "000000000000000304008305050040000000800000000006\
             060005080800ff0000008100000000000000000000000000\
             0000000000000000000000000000000000000000000055aa",
        ),
        (
            383,
            "000000000000000607008208080001000000800000000009\
             0900050a0a00bf0100004100000000000000000000000000\
             0000000000000000000000000000000000000000000055aa",
        ),
        (
            575,
            "00000000000000090a00070a0a0001000000400000000000\
             000000000000000000000000000000000000000000000000\
             0000000000000000000000000000000000000000000055aa",
        ),
    ];

    fn sfdisk_4k_image() -> Vec<u8> {
        let mut img = vec![0u8; 2048 * 4096];
        for (lba, hex) in SFDISK_4K_BLOCKS {
            assert_eq!(hex.len(), 2 * 72, "block {lba}");
            for i in 0..72 {
                img[lba * 4096 + 440 + i] = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
            }
        }
        img
    }

    #[test]
    fn sfdisk_written_4096_byte_sector_mbr() {
        let img = sfdisk_4k_image();
        let t = read_mbr_with_block_size(&img[..], 4096, Caps::default()).unwrap();
        // What `sfdisk --sector-size 4096 -d` printed: starts and sizes in 4096-byte sectors.
        let at = |start: u64, size: u64| ByteRange {
            offset: start * 4096,
            len: size * 4096,
        };
        let primaries: Vec<_> = t
            .primaries
            .iter()
            .map(|p| (p.range, p.entry.record.os_type))
            .collect();
        assert_eq!(primaries, [(at(64, 64), 0x83), (at(128, 1920), 0x0f)]);
        assert_eq!(t.logicals, [at(192, 128), at(384, 128), at(576, 64)]);
        assert_eq!(t.logical_types, [0x83, 0x82, 0x07]);
        // Size 512 is the same entry point as `read_mbr`, and is the wrong size for this image: the extended partition's
        // first EBR is then read at byte 128 * 512, which is zero, so the chain is refused.
        assert_eq!(
            read_mbr_with_block_size(&img[..], 512, Caps::default()),
            read_mbr(&img[..], Caps::default())
        );
        assert!(read_mbr(&img[..], Caps::default()).is_err());
    }

    #[test]
    fn a_4096_record_past_the_end_is_refused_by_validation() {
        // The extended record (slot 1, at 446 + 16) given size 3000 blocks: 128 + 3000 is past the 2048 blocks of the disk
        // at 4096, but inside the 16384 "blocks" a 512 count would see, and it overlaps no other record. Validation must
        // count in the given block size, so the error is `PastEnd` for index 1 and not a later range error.
        let mut img = sfdisk_4k_image();
        img[446 + 16 + 12..446 + 16 + 16].copy_from_slice(&3000u32.to_le_bytes());
        assert_eq!(
            read_mbr_with_block_size(&img[..], 4096, Caps::default()),
            Err(ReadError::Mbr(diskkit::mbr::Error::PastEnd { index: 1 }))
        );
    }

    #[test]
    fn mbr_block_size_other_than_512_or_4096_is_refused() {
        let img = sfdisk_4k_image();
        for bs in [0usize, 1, 511, 1024, 2048, 8192] {
            assert_eq!(
                read_mbr_with_block_size(&img[..], bs, Caps::default()),
                Err(ReadError::BlockSize(bs))
            );
        }
    }
}

/// Maps whose block size is not 512 (`apm.blocksize`), hand-built from the rules in `docs/sources.md` (`IOKit` `scan`).
mod apm_layout {
    use super::{DISK_BLOCKS, be_entry};
    use diskkit::part::ByteRange;
    use diskkit::probe::{Kind, apm_first_entry, probe_kind};
    use diskkit::readers::{Caps, read_apm};

    fn block0(img: &mut [u8], blk_size: u16) {
        img[0..2].copy_from_slice(&0x4552u16.to_be_bytes());
        img[2..4].copy_from_slice(&blk_size.to_be_bytes());
    }

    fn range(offset: u64, len: u64) -> ByteRange {
        ByteRange { offset, len }
    }

    #[test]
    fn entries_and_partitions_count_in_sb_blk_size() {
        let mut img = vec![0u8; DISK_BLOCKS * 512];
        block0(&mut img, 2048);
        // `be_entry` counts in 512, so block 4 * n is map block n at 2048.
        be_entry(&mut img, 4, 2, 1, 2, "Apple", "Apple_partition_map");
        be_entry(&mut img, 8, 2, 3, 4, "Main", "Apple_HFS");
        let t = read_apm(&img[..], Caps::default()).unwrap();
        assert_eq!(t.block_size, 2048);
        assert_eq!(t.partitions, [range(2048, 4096), range(6144, 8192)]);

        let first = apm_first_entry(&img).unwrap();
        assert_eq!(probe_kind(&img[..512], &[], Some(first)), Kind::Apm);
    }

    #[test]
    fn old_style_driver_entry_counts_in_2048() {
        let mut img = vec![0u8; DISK_BLOCKS * 512];
        block0(&mut img, 2048);
        be_entry(&mut img, 1, 4, 1, 4, "Apple", "Apple_partition_map");
        be_entry(&mut img, 2, 4, 8, 2, "Main", "Apple_HFS");
        be_entry(&mut img, 3, 4, 10, 2, "", "Apple_Free");
        be_entry(&mut img, 4, 4, 5, 1, "Macintosh", "Apple_Driver43");
        let t = read_apm(&img[..], Caps::default()).unwrap();
        assert_eq!(t.block_size, 512);
        assert_eq!(
            t.partitions,
            [range(512, 2048), range(4096, 1024), range(10240, 2048)]
        );
        assert_eq!(apm_first_entry(&img).unwrap(), &img[512..1024]);
    }
}
