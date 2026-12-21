//! Partitions as slices and `FileSource` (`part.*`, M2 and later).
//! The `part.slice` tests cover the byte-range arithmetic and the `Slice` of the disk built from it. Every image
//! is hand-built from `docs/sources.md` and parsed by the public parsers (GPT and MBR little-endian, APM big-endian, as
//! `docs/sources.md` records). The `part.file` test needs the `std` feature.

use diskkit::ByteSource;
use diskkit::apm;
use diskkit::gpt::{self, Header};
use diskkit::mbr::Sector;
use diskkit::part::{ByteRange, Error, apm_slice, gpt_slice, mbr_slice};
use diskkit::source::{self, Slice};

/// A disk of `blocks` 512-byte blocks in which every byte of block `n` is `n` modulo 251, so a slice that starts or ends
/// one block out reads the wrong value.
fn numbered_disk(blocks: usize) -> Vec<u8> {
    (0..blocks * 512)
        .map(|i| u8::try_from(i / 512 % 251).unwrap())
        .collect()
}

/// Checks that `s` is exactly blocks `first..=last` (512 bytes each) of a [`numbered_disk`].
fn assert_blocks(s: &Slice<&[u8]>, first: usize, last: usize) {
    assert_eq!(s.offset(), first as u64 * 512);
    assert_eq!(s.len(), (last - first + 1) as u64 * 512);
    let mut all = vec![0u8; (last - first + 1) * 512];
    s.read_at(0, &mut all).unwrap();
    assert_eq!(usize::from(all[0]), first % 251);
    assert_eq!(usize::from(all[all.len() - 1]), last % 251);
    // Nothing past the partition is reachable, even though the disk goes on.
    assert_eq!(
        s.read_at(s.len(), &mut [0u8; 1]),
        Err(source::Error::OutOfRange {
            offset: s.len(),
            len: 1
        })
    );
}

fn put(buf: &mut [u8], off: usize, bytes: &[u8]) {
    buf[off..off + bytes.len()].copy_from_slice(bytes);
}

/// Parses one GPT entry with the given LBAs out of a hand-built header (usable range 0 to `u64::MAX`) and array.
fn gpt_entry(start: u64, end: u64) -> gpt::Entry {
    let mut h = vec![0u8; 512];
    put(&mut h, 0, b"EFI PART");
    put(&mut h, 8, &0x0001_0000u32.to_le_bytes());
    put(&mut h, 12, &92u32.to_le_bytes());
    put(&mut h, 24, &1u64.to_le_bytes());
    put(&mut h, 48, &u64::MAX.to_le_bytes());
    put(&mut h, 72, &2u64.to_le_bytes());
    put(&mut h, 80, &1u32.to_le_bytes());
    put(&mut h, 84, &128u32.to_le_bytes());
    let header = Header::parse(&h, 1).unwrap();
    let mut a = vec![0u8; 128];
    put(&mut a, 0, &[0x28; 16]);
    put(&mut a, 32, &start.to_le_bytes());
    put(&mut a, 40, &end.to_le_bytes());
    header
        .entries(&a, 1 << 20)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
}

#[test]
fn gpt_slice_inclusive_end() {
    // LBAs 40 through 99 inclusive are 60 blocks, not 59.
    let e = gpt_entry(40, 99);
    for bs in [512u64, 4096] {
        let disk = 100 * bs;
        let r = ByteRange::from_gpt(&e, bs, disk).unwrap();
        assert_eq!(
            r,
            ByteRange {
                offset: 40 * bs,
                len: 60 * bs
            }
        );
        // One block short of the end is an error; one block of slack and a huge disk are fine.
        assert_eq!(ByteRange::from_gpt(&e, bs, disk - bs), Err(Error::PastEnd));
        assert_eq!(ByteRange::from_gpt(&e, bs, disk - 1), Err(Error::PastEnd));
        assert_eq!(ByteRange::from_gpt(&e, bs, disk + bs).unwrap(), r);
        assert_eq!(ByteRange::from_gpt(&e, bs, u64::MAX).unwrap(), r);
    }
    // The slice of the disk: the length comes from the source, not from the caller.
    let disk = numbered_disk(101);
    assert_blocks(&gpt_slice(&disk[..], &e, 512).unwrap(), 40, 99);
    assert_eq!(
        gpt_slice(&disk[..99 * 512], &e, 512).unwrap_err(),
        Error::PastEnd
    );
    assert_eq!(
        gpt_slice(&disk[..], &e, 0).unwrap_err(),
        Error::ZeroBlockSize
    );

    // A single-block partition (start == end) is one block long.
    let one = gpt_entry(7, 7);
    assert_eq!(
        ByteRange::from_gpt(&one, 512, 8 * 512).unwrap(),
        ByteRange {
            offset: 7 * 512,
            len: 512
        }
    );

    // Block size zero, overflow of count and of the byte offset.
    assert_eq!(
        ByteRange::from_gpt(&e, 0, u64::MAX),
        Err(Error::ZeroBlockSize)
    );
    assert_eq!(
        ByteRange::from_gpt(&gpt_entry(0, u64::MAX), 512, u64::MAX),
        Err(Error::Overflow)
    );
    assert_eq!(
        ByteRange::from_gpt(&gpt_entry(u64::MAX, u64::MAX), 512, u64::MAX),
        Err(Error::Overflow)
    );
    assert_eq!(
        ByteRange::from_gpt(&gpt_entry(0, u64::MAX - 1), 2, u64::MAX),
        Err(Error::Overflow)
    );
    // The parser refuses an end below the start, so mutate a parsed entry to reach that case.
    let mut backwards = gpt_entry(40, 99);
    backwards.ending_lba = 39;
    assert_eq!(
        ByteRange::from_gpt(&backwards, 512, u64::MAX),
        Err(Error::EndBeforeStart)
    );
}

/// A sector whose first record is `start` for `size` blocks, parsed and validated against `disk_blocks`.
fn mbr_entry(start: u32, size: u32, disk_blocks: u64) -> diskkit::mbr::Entry {
    let mut b = [0u8; 512];
    b[510] = 0x55;
    b[511] = 0xAA;
    b[446 + 4] = 0x83;
    b[446 + 8..446 + 12].copy_from_slice(&start.to_le_bytes());
    b[446 + 12..446 + 16].copy_from_slice(&size.to_le_bytes());
    let v = Sector::parse(&b).unwrap().validate(disk_blocks).unwrap();
    *v.entries().next().unwrap()
}

#[test]
fn mbr_slice_uses_size() {
    // Start 100 for 50 blocks ends at block 150; the size is a count, not an end block.
    let e = mbr_entry(100, 50, 1000);
    for bs in [512u64, 4096] {
        let r = ByteRange::from_mbr(&e, bs, 150 * bs).unwrap();
        assert_eq!(
            r,
            ByteRange {
                offset: 100 * bs,
                len: 50 * bs
            }
        );
        assert_eq!(
            ByteRange::from_mbr(&e, bs, 150 * bs - 1),
            Err(Error::PastEnd)
        );
        assert_eq!(ByteRange::from_mbr(&e, bs, 149 * bs), Err(Error::PastEnd));
        assert_eq!(ByteRange::from_mbr(&e, bs, 151 * bs).unwrap(), r);
    }
    let disk = numbered_disk(151);
    assert_blocks(&mbr_slice(&disk[..], &e, 512).unwrap(), 100, 149);
    assert_eq!(
        mbr_slice(&disk[..150 * 512 - 1], &e, 512).unwrap_err(),
        Error::PastEnd
    );
    assert_eq!(
        ByteRange::from_mbr(&e, 0, u64::MAX),
        Err(Error::ZeroBlockSize)
    );
    // Largest 32-bit LBAs with a block size that pushes them past 64 bits.
    let big = mbr_entry(u32::MAX, u32::MAX, u64::from(u32::MAX) * 2);
    assert_eq!(
        ByteRange::from_mbr(&big, 1 << 40, u64::MAX),
        Err(Error::Overflow)
    );
    // Start fits but start plus length does not.
    assert_eq!(
        ByteRange::from_mbr(&big, 1 << 32, u64::MAX),
        Err(Error::Overflow)
    );
    assert_eq!(
        ByteRange::from_mbr(&big, 512, 512 * u64::from(u32::MAX)),
        Err(Error::PastEnd)
    );
}

/// A 512-byte APM entry with `pmPyPartStart` and `pmPartBlkCnt` set (offsets 8 and 12, big-endian).
fn apm_block(start: u32, count: u32) -> Vec<u8> {
    let mut b = vec![0u8; apm::BLOCK_SIZE];
    b[0..2].copy_from_slice(&0x504Du16.to_be_bytes());
    b[4..8].copy_from_slice(&1u32.to_be_bytes());
    b[8..12].copy_from_slice(&start.to_be_bytes());
    b[12..16].copy_from_slice(&count.to_be_bytes());
    b[48..57].copy_from_slice(b"Apple_HFS");
    b
}

#[test]
fn apm_slice_uses_block_count() {
    let block = apm_block(64, 1000);
    let e = apm::Entry::parse(&block).unwrap();
    // The caller picks the block size; 512 is the map's own unit, 4096 only shows the parameter is honoured.
    for bs in [512u64, 4096] {
        let disk = 1064 * bs;
        let r = ByteRange::from_apm(&e, bs, disk).unwrap();
        assert_eq!(
            r,
            ByteRange {
                offset: 64 * bs,
                len: 1000 * bs
            }
        );
        assert_eq!(ByteRange::from_apm(&e, bs, disk - 1), Err(Error::PastEnd));
        assert_eq!(ByteRange::from_apm(&e, bs, disk - bs), Err(Error::PastEnd));
        assert_eq!(ByteRange::from_apm(&e, bs, disk + 1).unwrap(), r);
    }
    let disk = numbered_disk(1065);
    assert_blocks(&apm_slice(&disk[..], &e, 512).unwrap(), 64, 1063);
    assert_eq!(
        apm_slice(&disk[..1063 * 512], &e, 512).unwrap_err(),
        Error::PastEnd
    );
    assert_eq!(
        ByteRange::from_apm(&e, 0, u64::MAX),
        Err(Error::ZeroBlockSize)
    );
    let big = apm_block(u32::MAX, u32::MAX);
    let big = apm::Entry::parse(&big).unwrap();
    assert_eq!(
        ByteRange::from_apm(&big, 1 << 33, u64::MAX),
        Err(Error::Overflow)
    );
    assert_eq!(ByteRange::from_apm(&big, 512, 1 << 40), Err(Error::PastEnd));
}

#[test]
fn from_blocks_edges_and_error_text() {
    // An empty range at the very end of the disk fits; one block past it does not.
    assert_eq!(
        ByteRange::from_blocks(10, 0, 512, 10 * 512).unwrap(),
        ByteRange {
            offset: 5120,
            len: 0
        }
    );
    assert_eq!(
        ByteRange::from_blocks(11, 0, 512, 10 * 512),
        Err(Error::PastEnd)
    );
    for e in [
        Error::ZeroBlockSize,
        Error::EndBeforeStart,
        Error::Overflow,
        Error::PastEnd,
    ] {
        let dynamic: &dyn core::error::Error = &e;
        assert_ne!(dynamic.to_string(), "");
    }
}

/// A range computed against a claimed disk length is checked again against the source it is applied to.
#[test]
fn a_range_becomes_a_slice_checked_against_the_source() {
    let disk = numbered_disk(10);
    let range = |offset, len| ByteRange { offset, len };
    assert_blocks(&range(2 * 512, 8 * 512).slice(&disk[..]).unwrap(), 2, 9);
    for r in [
        range(2 * 512, 8 * 512 + 1),
        range(10 * 512 + 1, 0),
        range(u64::MAX, 2),
    ] {
        assert_eq!(r.slice(&disk[..]).unwrap_err(), Error::PastEnd, "{r:?}");
    }
}

#[test]
#[cfg_attr(
    not(all(feature = "std", any(windows, unix))),
    ignore = "part.file: run with --features std (see ROADMAP.md)"
)]
fn file_source_reads_at_offsets() {
    #[cfg(all(feature = "std", any(windows, unix)))]
    {
        use diskkit::ByteSource;
        use diskkit::file::FileSource;
        use diskkit::source::{self, Slice};
        use std::io::ErrorKind;

        let dir = std::env::temp_dir().join(format!("diskkit-file-source-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("bytes.bin");
        // 2000 bytes whose value depends on the whole offset (period 251), so a read at the wrong place shows.
        let data: Vec<u8> = (0..2000u32).map(|i| (i % 251) as u8).collect();
        std::fs::write(&path, &data).unwrap();

        let src = FileSource::open(&path).unwrap();
        assert_eq!(src.len(), 2000);
        assert!(!src.is_empty());
        // Out of order, so nothing depends on a shared cursor.
        for (offset, len) in [
            (1500usize, 500usize),
            (0, 1),
            (513, 700),
            (3, 9),
            (0, 2000),
            (2000, 0),
        ] {
            let mut buf = vec![0u8; len];
            src.read_at(offset as u64, &mut buf).unwrap();
            assert_eq!(buf, data[offset..offset + len], "{offset} {len}");
        }
        for (offset, len) in [(1999u64, 2usize), (2000, 1), (2001, 0), (u64::MAX, 1)] {
            let mut buf = vec![0xEEu8; len];
            assert_eq!(
                src.read_at(offset, &mut buf),
                Err(source::Error::OutOfRange {
                    offset,
                    len: len as u64
                })
            );
            assert!(buf.iter().all(|&b| b == 0xEE), "buffer touched at {offset}");
        }
        // It is a `ByteSource` like any other: a window of it reads the right bytes.
        let window = Slice::new(&src, 100, 50).unwrap();
        let mut buf = [0u8; 4];
        window.read_at(46, &mut buf).unwrap();
        assert_eq!(buf, data[146..150]);

        // Opening and reading changed nothing.
        assert_eq!(std::fs::read(&path).unwrap(), data);
        // A file that shrinks afterwards is a source error, not a short or zero-filled read.
        std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len(1000)
            .unwrap();
        let mut buf = [0u8; 16];
        assert_eq!(src.read_at(990, &mut buf), Err(source::Error::Source));
        src.read_at(984, &mut buf).unwrap();
        assert_eq!(buf, data[984..1000]);
        drop(src);

        // Only regular files open; a missing path keeps its kind.
        assert_eq!(FileSource::open(&dir).unwrap_err().kind(), ErrorKind::Other);
        assert_eq!(
            FileSource::open(dir.join("missing")).unwrap_err().kind(),
            ErrorKind::NotFound
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
