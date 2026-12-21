//! Apple Partition Map (`apm.*`, M2).
//! A row not built would get an `#[ignore]`d stub named for its ROADMAP.md row id, filled in when the row is built,
//! never deleted.
//!
//! Every image below is hand-built from `docs/sources.md` (the `Block0` and `dpme` structures of Apple's
//! `IOApplePartitionScheme.h`, big-endian, and the block-size rule of `IOApplePartitionScheme::scan`); no source gives a
//! test vector.

use diskkit::apm::{BLOCK_SIZE, Ddm, DriverDescriptor, Entry, Error, Layout, MAX_DRIVERS, Map};
use diskkit::part::ByteRange;

const CAP: u32 = 64;

/// Builds block 0 by hand from `docs/sources.md` (no vector exists in any source): sbSig 0, sbBlkSize 2, sbBlkCount 4,
/// sbDrvrCount 16, descriptors from 18 in 8-byte steps (ddBlock 4, ddSize 2, ddType 2), big-endian.
fn ddm_block(
    sig: u16,
    blk: u16,
    count: u32,
    drivers: &[(u32, u16, u16)],
    announced: u16,
) -> Vec<u8> {
    let mut b = vec![0u8; BLOCK_SIZE];
    b[0..2].copy_from_slice(&sig.to_be_bytes());
    b[2..4].copy_from_slice(&blk.to_be_bytes());
    b[4..8].copy_from_slice(&count.to_be_bytes());
    b[16..18].copy_from_slice(&announced.to_be_bytes());
    for (i, (block, size, ty)) in drivers.iter().enumerate() {
        let at = 18 + i * 8;
        b[at..at + 4].copy_from_slice(&block.to_be_bytes());
        b[at + 4..at + 6].copy_from_slice(&size.to_be_bytes());
        b[at + 6..at + 8].copy_from_slice(&ty.to_be_bytes());
    }
    b
}

#[test]
fn ddm_fields_at_offsets() {
    let b = ddm_block(0x4552, 512, 0x0001_0002, &[(64, 32, 1), (96, 8, 0x0701)], 2);
    let d = Ddm::parse(&b).unwrap();
    assert_eq!(
        (d.blk_size, d.blk_count, d.drvr_count),
        (512, 0x0001_0002, 2)
    );
    assert_eq!(d.block_size(), 512);
    let v: Vec<_> = d.drivers().collect();
    assert_eq!(
        v,
        [
            DriverDescriptor {
                block: 64,
                size: 32,
                kind: 1
            },
            DriverDescriptor {
                block: 96,
                size: 8,
                kind: 0x0701
            },
        ]
    );
}

#[test]
fn bad_ddm_signature_rejected() {
    let b = ddm_block(0x504D, 512, 8, &[], 0);
    assert_eq!(Ddm::parse(&b), Err(Error::BadDdmSignature));
    assert_eq!(Ddm::parse(&[0u8; BLOCK_SIZE]), Err(Error::BadDdmSignature));
}

#[test]
fn ddm_block_size_reported_as_value() {
    for sz in [0u16, 513, 2048] {
        let b = ddm_block(0x4552, sz, 1, &[], 0);
        assert_eq!(Ddm::parse(&b).unwrap().block_size(), sz);
    }
}

#[test]
fn ddm_driver_count_over_room_rejected() {
    assert_eq!(MAX_DRIVERS, 61);
    // The last descriptor fits exactly: bytes 18 + 60 * 8 .. 506.
    let full = vec![(7, 1, 1); MAX_DRIVERS];
    let b = ddm_block(0x4552, 512, 1, &full, 61);
    let d = Ddm::parse(&b).unwrap();
    assert_eq!(d.drivers().count(), 61);
    assert_eq!(d.drivers().last().unwrap().block, 7);
    for n in [62u16, 100, 0xFFFF] {
        let b = ddm_block(0x4552, 512, 1, &[], n);
        assert_eq!(Ddm::parse(&b), Err(Error::DriverCountTooLarge));
    }
}

#[test]
fn ddm_truncated_rejected() {
    let b = ddm_block(0x4552, 512, 1, &[(1, 1, 1)], 1);
    assert_eq!(Ddm::parse(&b[..511]), Err(Error::Truncated));
    assert_eq!(Ddm::parse(&[]), Err(Error::Truncated));
}

#[test]
fn ddm_bit_flip_and_truncation_sweep_never_panics() {
    let b = ddm_block(0x4552, 512, 9, &[(64, 32, 1), (96, 8, 0x0701)], 2);
    for i in 0..=b.len() {
        let _ = Ddm::parse(&b[..i]);
    }
    for byte in 0..b.len() {
        for bit in 0..8 {
            let mut m = b.clone();
            m[byte] ^= 1 << bit;
            if let Ok(d) = Ddm::parse(&m) {
                assert!(d.drivers().count() <= MAX_DRIVERS);
            }
        }
    }
}

/// Builds one 512-byte entry: pmSig, pmMapBlkCnt, pmPyPartStart, pmPartBlkCnt, name, type, status at the derived offsets.
fn entry(sig: u16, map: u32, start: u32, count: u32, name: &str, ty: &str, status: u32) -> Vec<u8> {
    let mut b = vec![0u8; BLOCK_SIZE];
    b[0..2].copy_from_slice(&sig.to_be_bytes());
    // pmSigPad at 2..4 stays zero.
    b[4..8].copy_from_slice(&map.to_be_bytes());
    b[8..12].copy_from_slice(&start.to_be_bytes());
    b[12..16].copy_from_slice(&count.to_be_bytes());
    b[16..16 + name.len()].copy_from_slice(name.as_bytes());
    b[48..48 + ty.len()].copy_from_slice(ty.as_bytes());
    b[88..92].copy_from_slice(&status.to_be_bytes());
    b
}

/// A four-entry map: the map itself, an HFS partition, free space, a second HFS partition.
fn map4() -> Vec<u8> {
    let mut v = entry(0x504D, 4, 1, 4, "Apple", "Apple_partition_map", 3);
    v.extend(entry(0x504D, 4, 64, 1000, "MacOS", "Apple_HFS", 0x37));
    v.extend(entry(0x504D, 4, 1064, 50, "", "Apple_Free", 0));
    v.extend(entry(0x504D, 4, 1114, 10, "Data", "Apple_HFS", 0x3));
    v
}

#[test]
fn entry_fields_at_offsets() {
    // Distinct values per field so a swapped offset shows up.
    let b = entry(
        0x504D,
        0x0102_0304,
        0x1111_2222,
        0x3333_4444,
        "Macintosh",
        "Apple_HFS",
        0xA5B6_C7D8,
    );
    let e = Entry::parse(&b).unwrap();
    assert_eq!(e.sig, 0x504D);
    assert_eq!(e.map_blk_cnt, 0x0102_0304);
    assert_eq!(e.py_part_start, 0x1111_2222);
    assert_eq!(e.part_blk_cnt, 0x3333_4444);
    assert_eq!(e.name(), b"Macintosh");
    assert_eq!(e.type_name(), b"Apple_HFS");
    assert_eq!(&e.part_name[..9], b"Macintosh");
    assert!(e.part_name[9..].iter().all(|&x| x == 0));
    assert_eq!(&e.par_type[..9], b"Apple_HFS");
    assert_eq!(e.part_status, 0xA5B6_C7D8);

    // The older signature is accepted; others and a non-zero pad are not; a short slice is truncated.
    let old = entry(0x5453, 1, 0, 0, "", "Apple_HFS", 0);
    assert_eq!(Entry::parse(&old).unwrap().sig, 0x5453);
    let bad = entry(0x4552, 1, 0, 0, "", "Apple_HFS", 0);
    assert_eq!(Entry::parse(&bad), Err(Error::BadSignature));
    let mut padded = entry(0x504D, 1, 0, 0, "", "Apple_HFS", 0);
    padded[3] = 1;
    assert_eq!(Entry::parse(&padded), Err(Error::NonZeroPad));
    assert_eq!(Entry::parse(&b[..511]), Err(Error::Truncated));
}

#[test]
fn entries_disagreeing_on_map_size_rejected() {
    let mut v = entry(0x504D, 3, 1, 3, "Apple", "Apple_partition_map", 0);
    v.extend(entry(0x504D, 3, 10, 5, "A", "Apple_HFS", 0));
    v.extend(entry(0x504D, 2, 20, 5, "B", "Apple_HFS", 0));
    let map = Map::parse(&v, 512, CAP).unwrap();
    let got: Vec<_> = map.partitions().collect();
    assert_eq!(got.len(), 3);
    assert!(got[0].is_ok() && got[1].is_ok());
    assert_eq!(got[2], Err(Error::MapSizeMismatch));

    // A disagreeing Apple_Free entry is still checked, not silently skipped.
    let mut w = entry(0x504D, 2, 1, 2, "Apple", "Apple_partition_map", 0);
    w.extend(entry(0x504D, 9, 20, 5, "", "Apple_Free", 0));
    let map = Map::parse(&w, 512, CAP).unwrap();
    let got: Vec<_> = map.partitions().collect();
    assert_eq!(got.last(), Some(&Err(Error::MapSizeMismatch)));
}

#[test]
fn map_count_checked_before_reading() {
    // The first entry announces 4 blocks but only 3 follow: refused up front, nothing yielded.
    let v = map4();
    assert_eq!(
        Map::parse(&v[..3 * BLOCK_SIZE], 512, CAP).unwrap_err(),
        Error::Truncated
    );
    // Over the caller's cap: refused although the slice is long enough.
    assert_eq!(Map::parse(&v, 512, 3).unwrap_err(), Error::MapTooLarge);
    assert!(Map::parse(&v, 512, 4).is_ok());
    // A huge count never sizes anything: u32::MAX against a small slice, with a cap that allows it.
    let huge = entry(0x504D, u32::MAX, 0, 0, "", "Apple_HFS", 0);
    assert_eq!(
        Map::parse(&huge, 512, u32::MAX).unwrap_err(),
        Error::Truncated
    );
    // Zero is not a map size.
    let zero = entry(0x504D, 0, 0, 0, "", "Apple_HFS", 0);
    assert_eq!(Map::parse(&zero, 512, CAP).unwrap_err(), Error::ZeroMapSize);
    // Bytes past the announced map are ignored.
    let mut longer = v.clone();
    longer.extend(vec![0xFFu8; 3 * BLOCK_SIZE]);
    assert_eq!(Map::parse(&longer, 512, CAP).unwrap().len(), 4);
}

#[test]
fn free_entries_skipped() {
    let v = map4();
    let map = Map::parse(&v, 512, CAP).unwrap();
    let got: Vec<_> = map.partitions().map(Result::unwrap).collect();
    let types: Vec<&[u8]> = got.iter().map(Entry::type_name).collect();
    // The map's own entry is reported; the free entry is not.
    assert_eq!(
        types,
        [
            &b"Apple_partition_map"[..],
            &b"Apple_HFS"[..],
            &b"Apple_HFS"[..]
        ]
    );
    assert_eq!(got[1].py_part_start, 64);
    assert_eq!(got[2].py_part_start, 1114);
}

/// Lays `entries` out `stride` bytes apart from byte `stride`, after the block 0 given.
fn disk(block0: &[u8], stride: usize, entries: &[Vec<u8>]) -> Vec<u8> {
    let mut d = vec![0u8; stride * (entries.len() + 1)];
    d[..BLOCK_SIZE].copy_from_slice(block0);
    for (i, e) in entries.iter().enumerate() {
        let at = stride * (i + 1);
        d[at..at + BLOCK_SIZE].copy_from_slice(e);
    }
    d
}

#[test]
fn block_size_not_a_multiple_of_512_is_unsupported() {
    let v = map4();
    for size in [0, 1, 511, 513, 768, 2047] {
        assert_eq!(Map::parse(&v, size, CAP).unwrap_err(), Error::Unsupported);
    }
    assert!(Map::parse(&v, 512, CAP).is_ok());
    // The same from block 0: a bad sbBlkSize is not replaced by the device's size.
    for sz in [0u16, 513] {
        let b = ddm_block(0x4552, sz, 1, &[], 0);
        assert_eq!(Layout::detect(&b, &[0; 2], 512), Err(Error::Unsupported));
    }
    let b = ddm_block(0x4552, 512, 1, &[], 0);
    assert_eq!(
        Layout::detect(&b[..511], &[0; 2], 512),
        Err(Error::Truncated)
    );
    assert_eq!(Layout::detect(&b, &[0; 1], 512), Err(Error::Truncated));
}

#[test]
fn map_block_size_comes_from_block_0() {
    for bs in [512u16, 1024, 2048, 4096] {
        let stride = usize::from(bs);
        let entries = [
            entry(0x504D, 2, 1, 2, "Apple", "Apple_partition_map", 3),
            entry(0x504D, 2, 10, 20, "A", "Apple_HFS", 0x33),
        ];
        let d = disk(&ddm_block(0x4552, bs, 100, &[], 0), stride, &entries);
        // The device's own block size is not consulted when block 0 has its signature.
        let l = Layout::detect(&d, &d[512..], 512).unwrap();
        assert_eq!(l.block_size(), u32::from(bs));
        assert!(!l.is_old_style());
        let map = Map::parse(&d[stride..], stride, CAP).unwrap();
        let got: Vec<_> = map.partitions().map(Result::unwrap).collect();
        assert_eq!(got.len(), 2);
        assert_eq!(got[1].name(), b"A");
        assert_eq!(map.entry(2), Some(Ok(got[1])));
        assert_eq!(map.entry(0), None);
        assert_eq!(map.entry(3), None);
        // The partition fields count in the same unit.
        let unit = u64::from(l.partition_block_size(2, &got[1]));
        let r = ByteRange::from_apm(&got[1], unit, d.len() as u64 * 100).unwrap();
        assert_eq!((r.offset, r.len), (10 * u64::from(bs), 20 * u64::from(bs)));
        // The last block of the map must be there in full.
        assert_eq!(
            Map::parse(&d[stride..d.len() - 1], stride, CAP).unwrap_err(),
            Error::Truncated
        );
    }
}

#[test]
fn without_block_0_signature_the_device_block_size_is_used() {
    let b = ddm_block(0, 512, 1, &[], 0);
    let l = Layout::detect(&b, &[0; 2], 4096).unwrap();
    assert_eq!((l.block_size(), l.is_old_style()), (4096, false));
}

#[test]
fn old_style_map_counts_in_512_except_drivers_at_multiples_of_4() {
    // sbBlkSize 2048, but the entries are 512 apart. Entry numbers are 1-based.
    let types = [
        "Apple_partition_map",
        "Apple_Driver",
        "Apple_HFS",
        "Apple_Driver43",
        "Apple_Driver43_CD",
        "Apple_Driver_ATA",
        "Apple_Driver_ATAPI",
        "Apple_HFS",
        "Apple_Free",
        "Apple_Free",
        "Apple_Free",
        "Apple_Patches",
    ];
    let entries: Vec<_> = types
        .iter()
        .map(|t| entry(0x504D, 12, 64, 8, "", t, 0))
        .collect();
    let d = disk(&ddm_block(0x4552, 2048, 100, &[], 0), 512, &entries);
    let l = Layout::detect(&d, &d[512..], 2048).unwrap();
    assert_eq!((l.block_size(), l.is_old_style()), (512, true));
    let map = Map::parse(&d[512..], 512, CAP).unwrap();
    let units: Vec<_> = (1..=12)
        .map(|n| l.partition_block_size(n, &map.entry(n).unwrap().unwrap()))
        .collect();
    // Only entries 4, 8 and 12 are candidates; 8 is not a driver type.
    assert_eq!(
        units,
        [512, 512, 512, 2048, 512, 512, 512, 512, 512, 512, 512, 2048]
    );
    // Every listed driver type counts in 2048 at entry 4; a similar name does not.
    for t in [
        "Apple_Driver",
        "Apple_Driver43",
        "Apple_Driver43_CD",
        "Apple_Driver_ATA",
        "Apple_Driver_ATAPI",
        "Apple_Patches",
    ] {
        let e = entry(0x504D, 12, 64, 8, "", t, 0);
        assert_eq!(l.partition_block_size(4, &Entry::parse(&e).unwrap()), 2048);
    }
    let e = entry(0x504D, 12, 64, 8, "", "Apple_Driver_X", 0);
    assert_eq!(l.partition_block_size(4, &Entry::parse(&e).unwrap()), 512);
    // The older signature at byte 512 does not make a map old-style, nor does a 4096-byte device.
    let b = ddm_block(0x4552, 2048, 100, &[], 0);
    assert!(
        !Layout::detect(&b, &[0x54, 0x53], 2048)
            .unwrap()
            .is_old_style()
    );
    let b = ddm_block(0x4552, 4096, 100, &[], 0);
    assert!(!Layout::detect(&b, b"PM", 2048).unwrap().is_old_style());
    // Without the block 0 signature, a 2048-byte device is treated the same way.
    let l = Layout::detect(&[0; BLOCK_SIZE], b"PM", 2048).unwrap();
    assert_eq!((l.block_size(), l.is_old_style()), (512, true));
}

#[test]
fn truncated_and_bit_flipped_maps_never_panic() {
    let v = map4();
    let walk = |data: &[u8]| {
        if let Ok(map) = Map::parse(data, 512, CAP) {
            for item in map.partitions() {
                let _ = item.map(|e| (e.name().len(), e.is_free()));
            }
        }
    };
    for len in 0..=v.len() {
        walk(&v[..len]);
        let _ = Entry::parse(&v[..len]);
    }
    // Flip every bit of the header area (first 128 bytes) of every block.
    for block in 0..4 {
        for byte in 0..128 {
            for bit in 0..8 {
                let mut m = v.clone();
                m[block * BLOCK_SIZE + byte] ^= 1 << bit;
                walk(&m);
            }
        }
    }
    // Every 16th byte of the rest, set to extremes.
    for at in (0..v.len()).step_by(16) {
        for val in [0x00, 0xFF] {
            let mut m = v.clone();
            m[at] = val;
            walk(&m);
        }
    }
}
