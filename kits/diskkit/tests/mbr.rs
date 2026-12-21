//! MBR (`mbr.*`, M2).
//! Every image is hand-built from `docs/sources.md` (UEFI 2.10 Tables 5.1 and 5.2): none of the specifications gives a
//! test vector. No specification states the byte order of the LBA fields; little-endian comes from util-linux code
//! (`pt-mbr.h`) and from an `sfdisk`-written image (`docs/sources.md`, Second pass and sfdisk check), so these tests
//! pin that reading in `mbr::lba_field`, backed by an implementation rather than a specification.

use diskkit::mbr::{
    Error, ExtendedError, ExtendedWalker, Kind, OS_TYPE_PROTECTIVE, Sector, Step, is_extended_type,
};

/// A 512-byte block with the 0xAA55 signature (byte 510 = 0x55, byte 511 = 0xAA) and nothing else.
fn blank() -> [u8; 512] {
    let mut b = [0u8; 512];
    b[510] = 0x55;
    b[511] = 0xAA;
    b
}

/// Write a record into slot `slot` at offset 446 + 16 * slot (Tables 5.1, 5.2).
fn put(b: &mut [u8; 512], slot: usize, os_type: u8, start: u32, size: u32) {
    let o = 446 + 16 * slot;
    b[o + 4] = os_type;
    b[o + 8..o + 12].copy_from_slice(&start.to_le_bytes());
    b[o + 12..o + 16].copy_from_slice(&size.to_le_bytes());
}

#[test]
fn sector_fields_at_offsets() {
    let mut b = blank();
    b[440..444].copy_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
    // Offsets 0 to 439 (BootCode, size unmodelled) and 444 to 445 (Unknown) must not leak into the result.
    b[0] = 0x11;
    b[439] = 0x22;
    b[444] = 0x33;
    b[445] = 0x44;
    // Marker bytes in each of the four record slots, to prove the 446 + 16 * n stride.
    for slot in 0..4u8 {
        put(
            &mut b,
            usize::from(slot),
            0x80 + slot,
            100 * (u32::from(slot) + 1),
            7,
        );
    }
    let s = Sector::parse(&b).unwrap();
    assert_eq!(s.disk_signature, [0xDE, 0xAD, 0xBE, 0xEF]);
    for (slot, r) in (0u8..).zip(s.records.iter()) {
        assert_eq!(r.os_type, 0x80 + slot);
        assert_eq!(r.starting_lba, 100 * (u32::from(slot) + 1));
    }
    // Bytes past 511 are ignored.
    let mut longer = b.to_vec();
    longer.extend_from_slice(&[0xFF; 512]);
    assert_eq!(Sector::parse(&longer).unwrap(), s);
}

#[test]
fn bad_signature_rejected() {
    let mut b = blank();
    b[510] = 0xAA; // bytes swapped: 0x55AA, not 0xAA55
    b[511] = 0x55;
    assert_eq!(Sector::parse(&b), Err(Error::BadSignature));
    let mut b = blank();
    b[511] = 0x00;
    assert_eq!(Sector::parse(&b), Err(Error::BadSignature));
    let mut b = blank();
    b[510] = 0x00;
    assert_eq!(Sector::parse(&b), Err(Error::BadSignature));
    // Too short is its own error, and the message is printable.
    let e = Sector::parse(&b[..511]).unwrap_err();
    assert_eq!(e, Error::TooShort { len: 511 });
    assert_ne!(e.to_string(), "");
    let _: &dyn core::error::Error = &e;
}

#[test]
fn record_fields_at_offsets() {
    let mut b = blank();
    let o = 446 + 16; // slot 1, to avoid agreeing with slot 0 by accident
    b[o] = 0x80;
    b[o + 1..o + 4].copy_from_slice(&[0x01, 0x02, 0x03]);
    b[o + 4] = 0x83;
    b[o + 5..o + 8].copy_from_slice(&[0x04, 0x05, 0x06]);
    b[o + 8..o + 12].copy_from_slice(&[0x01, 0x02, 0x03, 0x04]);
    b[o + 12..o + 16].copy_from_slice(&[0x10, 0x20, 0x30, 0x00]);
    let r = Sector::parse(&b).unwrap().records[1];
    assert_eq!(r.boot_indicator, 0x80);
    assert_eq!(r.starting_chs, [0x01, 0x02, 0x03]);
    assert_eq!(r.os_type, 0x83);
    assert_eq!(r.ending_chs, [0x04, 0x05, 0x06]);
    // Little-endian, from util-linux code and an sfdisk-written image (docs/sources.md); no specification states it.
    assert_eq!(r.starting_lba, 0x0403_0201);
    assert_eq!(r.size_in_lba, 0x0030_2010);
    assert!(r.is_used());
}

#[test]
fn empty_records_are_skipped() {
    let mut b = blank();
    put(&mut b, 0, 0x00, 10, 10); // OSType 0: unused
    put(&mut b, 1, 0x83, 10, 0); // SizeInLBA 0: unused
    put(&mut b, 2, 0x83, 10, 10); // used
    // Unused records may carry nonsense that would fail validation if they were counted.
    put(&mut b, 3, 0x00, u32::MAX, u32::MAX);
    let s = Sector::parse(&b).unwrap();
    assert!(!s.records[0].is_used());
    assert!(!s.records[1].is_used());
    assert!(s.records[2].is_used());
    let v = s.validate(20).unwrap();
    let got: Vec<_> = v.entries().map(|e| (e.index, e.start, e.size)).collect();
    assert_eq!(got, [(2, 10, 10)]);
    // An entirely zero table is valid and empty, on a zero-block disk too.
    let v = Sector::parse(&blank()).unwrap().validate(0).unwrap();
    assert_eq!(v.entries().count(), 0);
}

#[test]
fn overlap_rejected() {
    let mut b = blank();
    put(&mut b, 0, 0x83, 100, 50); // blocks 100..150
    put(&mut b, 1, 0x83, 149, 10); // shares block 149
    let s = Sector::parse(&b).unwrap();
    assert_eq!(
        s.validate(1000),
        Err(Error::Overlap {
            first: 0,
            second: 1
        })
    );
    // Containment in the other direction, and slots out of address order.
    let mut b = blank();
    put(&mut b, 0, 0x83, 200, 10);
    put(&mut b, 3, 0x83, 100, 500);
    assert_eq!(
        Sector::parse(&b).unwrap().validate(1000),
        Err(Error::Overlap {
            first: 0,
            second: 3
        })
    );
    // A later slot wholly before an earlier one is fine (200..210 then 100..110), and so is one that ends exactly where
    // the earlier one starts (150..160 then 100..150).
    let mut b = blank();
    put(&mut b, 0, 0x83, 200, 10);
    put(&mut b, 1, 0x83, 100, 10);
    assert_eq!(
        Sector::parse(&b)
            .unwrap()
            .validate(1000)
            .unwrap()
            .entries()
            .count(),
        2
    );
    let mut b = blank();
    put(&mut b, 0, 0x83, 150, 10);
    put(&mut b, 1, 0x83, 100, 50);
    assert_eq!(
        Sector::parse(&b)
            .unwrap()
            .validate(1000)
            .unwrap()
            .entries()
            .count(),
        2
    );
    // Adjacent is not overlapping: 100..150 and 150..160.
    let mut b = blank();
    put(&mut b, 0, 0x83, 100, 50);
    put(&mut b, 1, 0x83, 150, 10);
    assert_eq!(
        Sector::parse(&b)
            .unwrap()
            .validate(1000)
            .unwrap()
            .entries()
            .count(),
        2
    );
}

#[test]
fn record_past_end_rejected() {
    let mut b = blank();
    put(&mut b, 2, 0x83, 100, 50); // blocks 100..150
    let s = Sector::parse(&b).unwrap();
    assert!(s.validate(150).is_ok(), "ends exactly at the last block");
    assert_eq!(s.validate(149), Err(Error::PastEnd { index: 2 }));
    assert_eq!(s.validate(0), Err(Error::PastEnd { index: 2 }));
    // 32-bit field maxima widen to u64 without wrapping: 0xFFFF_FFFF + 0xFFFF_FFFF needs 33 bits.
    let mut b = blank();
    put(&mut b, 0, 0x83, u32::MAX, u32::MAX);
    let s = Sector::parse(&b).unwrap();
    assert_eq!(
        s.validate(u64::from(u32::MAX)),
        Err(Error::PastEnd { index: 0 })
    );
    assert!(s.validate(2 * u64::from(u32::MAX)).is_ok());
}

#[test]
fn protective_record_is_not_a_partition() {
    // Table 5.4: OSType 0xEE, StartingLBA 1, SizeInLBA = disk size minus one.
    let mut b = blank();
    put(&mut b, 0, OS_TYPE_PROTECTIVE, 1, 999);
    let v = Sector::parse(&b).unwrap().validate(1000).unwrap();
    assert_eq!(v.partitions().count(), 0);
    let p = v.protective().expect("protective record reported");
    assert_eq!(
        (p.kind, p.index, p.start, p.size),
        (Kind::Protective, 0, 1, 999)
    );
    assert_eq!(v.entries().count(), 1);
    // An ordinary record beside it stays a partition.
    let mut b = blank();
    put(&mut b, 0, OS_TYPE_PROTECTIVE, 1, 10);
    put(&mut b, 1, 0x83, 20, 10);
    let v = Sector::parse(&b).unwrap().validate(1000).unwrap();
    let parts: Vec<_> = v.partitions().map(|e| e.index).collect();
    assert_eq!(parts, [1]);
    assert_eq!(v.protective().unwrap().index, 0);
    // Without one, there is no protective record.
    let mut b = blank();
    put(&mut b, 0, 0x83, 1, 10);
    assert!(
        Sector::parse(&b)
            .unwrap()
            .validate(1000)
            .unwrap()
            .protective()
            .is_none()
    );
}

#[test]
fn truncated_and_bit_flipped_sectors_do_not_panic() {
    let mut base = blank();
    base[440..444].copy_from_slice(&[1, 2, 3, 4]);
    put(&mut base, 0, OS_TYPE_PROTECTIVE, 1, 999);
    put(&mut base, 1, 0x83, 20, 10);
    put(&mut base, 2, 0x0C, 40, u32::MAX);
    let disks = [0u64, 1, 999, 1000, u64::from(u32::MAX), u64::MAX];
    let run = |bytes: &[u8]| {
        if let Ok(s) = Sector::parse(bytes) {
            for d in disks {
                let _ = s.validate(d);
            }
        }
    };
    for len in 0..=base.len() {
        run(&base[..len]);
    }
    for bit in 0..base.len() * 8 {
        let mut b = base;
        b[bit / 8] ^= 1 << (bit % 8);
        run(&b);
        // A flip together with truncation.
        run(&b[..bit % 513]);
    }
    // Deterministic pseudo-random fill (xorshift), signature forced valid so validation runs.
    let mut x = 0x2545_F491_4F6C_DD1Du64;
    for _ in 0..2000 {
        let mut b = [0u8; 512];
        for byte in &mut b {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *byte = x.to_le_bytes()[0];
        }
        b[510] = 0x55;
        b[511] = 0xAA;
        run(&b);
    }
}

// ---- mbr.extended -------------------------------------------------------------------------------------------------
// Every EBR below is hand-built from `docs/sources.md` (second pass). The layout (records 1 and 2 only, record 1 relative
// to the EBR's own sector, the link relative to the start of the extended partition, zero link ends the chain) comes from
// SECONDARY sources (util-linux code, Wikipedia), not a specification; these tests pin that reading.

const EXT_START: u64 = 1000;
const EXT_SIZE: u64 = 1000;

/// An EBR sector: record 1 `(os_type, start rel. to this EBR, size)`, record 2 `(os_type, start rel. to extended, size)`.
fn ebr(r1: Option<(u8, u32, u32)>, link: Option<(u8, u32, u32)>) -> [u8; 512] {
    let mut b = blank();
    if let Some((t, s, n)) = r1 {
        put(&mut b, 0, t, s, n);
    }
    if let Some((t, s, n)) = link {
        put(&mut b, 1, t, s, n);
    }
    b
}

/// Drive the walker over `(lba, sector)` pairs; returns logical `(start, size)` pairs or the first error.
fn walk(max: usize, sectors: &[(u64, [u8; 512])]) -> Result<Vec<(u64, u64)>, ExtendedError> {
    let mut w = ExtendedWalker::new(EXT_START, EXT_SIZE, max)?;
    let mut out = Vec::new();
    while let Some(lba) = w.next_lba() {
        let sector = sectors
            .iter()
            .find(|(l, _)| *l == lba)
            .map_or(&[][..], |(_, s)| s.as_slice());
        if let Step::Logical(l) = w.next(sector)? {
            out.push((l.start, l.size));
        }
    }
    Ok(out)
}

/// EBRs at 1000, 1300 and 1600; the second and third are reached through links relative to 1000.
fn three_links() -> Vec<(u64, [u8; 512])> {
    vec![
        (1000, ebr(Some((0x83, 63, 100)), Some((0x05, 300, 200)))),
        (1300, ebr(Some((0x83, 63, 100)), Some((0x05, 600, 200)))),
        (1600, ebr(Some((0x07, 63, 100)), None)),
    ]
}

#[test]
fn extended_partitions() {
    let got = walk(8, &three_links()).unwrap();
    // 1000 + 63, 1300 + 63, 1600 + 63: record 1 is relative to its own EBR, the link to the extended start.
    assert_eq!(got, [(1063, 100), (1363, 100), (1663, 100)]);
    // The OS type of each logical partition is the one in its own record 1, not the link's (0x05) or a constant.
    let sectors = three_links();
    let mut w = ExtendedWalker::new(EXT_START, EXT_SIZE, 8).unwrap();
    let mut types = Vec::new();
    while let Some(lba) = w.next_lba() {
        let sector = &sectors.iter().find(|(l, _)| *l == lba).unwrap().1;
        if let Step::Logical(l) = w.next(sector).unwrap() {
            types.push(l.os_type);
        }
    }
    assert_eq!(types, [0x83, 0x83, 0x07]);
    // The extended range is 1000..2000. A logical partition ending exactly at 2000 fits; one sector more is refused.
    let fits = [(1000, ebr(Some((0x83, 1, 999)), None))];
    assert_eq!(walk(8, &fits), Ok(vec![(1001, 999)]));
    let over = [(1000, ebr(Some((0x83, 1, 1000)), None))];
    assert_eq!(walk(8, &over), Err(ExtendedError::LogicalOutOfRange));
}

#[test]
fn extended_type_codes() {
    for t in [0x05, 0x0F, 0x85] {
        assert!(is_extended_type(t));
        let s = [
            (1000, ebr(Some((0x83, 1, 10)), Some((t, 300, 100)))),
            (1300, ebr(Some((0x83, 1, 10)), None)),
        ];
        assert_eq!(walk(4, &s).unwrap().len(), 2);
    }
    assert!(!is_extended_type(0x83));
    let s = [(1000, ebr(Some((0x83, 1, 10)), Some((0x83, 300, 100))))];
    assert_eq!(walk(4, &s), Err(ExtendedError::BadLink));
}

#[test]
fn extended_step_shape() {
    let s = three_links();
    let mut w = ExtendedWalker::new(EXT_START, EXT_SIZE, 8).unwrap();
    assert_eq!(w.next_lba(), Some(1000));
    let Step::Logical(l) = w.next(&s[0].1).unwrap() else {
        panic!("expected a logical partition");
    };
    assert_eq!(
        (l.start, l.size, l.os_type, l.next_ebr),
        (1063, 100, 0x83, Some(1300))
    );
    assert_eq!(w.next_lba(), Some(1300));
    w.next(&s[1].1).unwrap();
    let Step::Logical(l) = w.next(&s[2].1).unwrap() else {
        panic!("expected a logical partition");
    };
    assert_eq!(l.next_ebr, None);
    assert_eq!(w.next_lba(), None);
    assert_eq!(w.next(&s[2].1), Err(ExtendedError::Finished));
}

#[test]
fn extended_empty_record_one_with_link() {
    let s = [
        (1000, ebr(None, Some((0x05, 300, 100)))),
        (1300, ebr(Some((0x83, 1, 10)), None)),
    ];
    let mut w = ExtendedWalker::new(EXT_START, EXT_SIZE, 4).unwrap();
    assert_eq!(w.next(&s[0].1), Ok(Step::NextEbrLba(1300)));
    assert!(matches!(w.next(&s[1].1), Ok(Step::Logical(_))));
    // An entirely empty EBR ends the chain without a partition.
    let mut w = ExtendedWalker::new(EXT_START, EXT_SIZE, 4).unwrap();
    assert_eq!(w.next(&ebr(None, None)), Ok(Step::End));
}

#[test]
fn extended_loop_is_an_error() {
    // The link of the first EBR points back at the extended start, which is the EBR itself.
    let s = [(1000, ebr(Some((0x83, 1, 10)), Some((0x05, 0, 100))))];
    assert_eq!(walk(8, &s), Err(ExtendedError::LinkNotForward));
    // A backward link from a later EBR.
    let s = [
        (1000, ebr(Some((0x83, 1, 10)), Some((0x05, 300, 100)))),
        (1300, ebr(Some((0x83, 1, 10)), Some((0x05, 100, 100)))),
    ];
    assert_eq!(walk(8, &s), Err(ExtendedError::LinkNotForward));
}

#[test]
fn extended_link_outside_range() {
    let s = [(1000, ebr(Some((0x83, 1, 10)), Some((0x05, 5000, 100))))];
    assert_eq!(walk(8, &s), Err(ExtendedError::LinkOutOfRange));
    // Starts inside but runs past the end (1900 + 200 > 2000).
    let s = [(1000, ebr(Some((0x83, 1, 10)), Some((0x05, 900, 200))))];
    assert_eq!(walk(8, &s), Err(ExtendedError::LinkOutOfRange));
    // A u32 start plus a base near u64::MAX must not wrap.
    let mut w = ExtendedWalker::new(u64::MAX - 10, 10, 8).unwrap();
    let sec = ebr(Some((0x83, 1, 1)), Some((0x05, u32::MAX, 1)));
    assert_eq!(w.next(&sec), Err(ExtendedError::LinkOutOfRange));
}

#[test]
fn extended_logical_outside_range() {
    let s = [(1000, ebr(Some((0x83, 1, 2000)), None))];
    assert_eq!(walk(8, &s), Err(ExtendedError::LogicalOutOfRange));
    let mut w = ExtendedWalker::new(u64::MAX - 10, 10, 8).unwrap();
    assert_eq!(
        w.next(&ebr(Some((0x83, u32::MAX, 1)), None)),
        Err(ExtendedError::LogicalOutOfRange)
    );
    assert_eq!(
        ExtendedWalker::new(u64::MAX, 2, 1).unwrap_err(),
        ExtendedError::BadExtendedRange
    );
}

#[test]
fn extended_zero_size() {
    // A zero-size extended partition has no EBR to read.
    let mut w = ExtendedWalker::new(EXT_START, 0, 8).unwrap();
    assert_eq!(w.next_lba(), None);
    assert_eq!(w.next(&blank()), Err(ExtendedError::Finished));
    // A zero-size link is refused rather than followed.
    let s = [(1000, ebr(Some((0x83, 1, 10)), Some((0x05, 300, 0))))];
    assert_eq!(walk(8, &s), Err(ExtendedError::BadLink));
    // A zero-size record 1 is not a partition.
    let mut w = ExtendedWalker::new(EXT_START, EXT_SIZE, 8).unwrap();
    assert_eq!(w.next(&ebr(Some((0x83, 1, 0)), None)), Ok(Step::End));
}

#[test]
fn extended_cap_hit() {
    assert_eq!(walk(2, &three_links()), Err(ExtendedError::TooManyLinks));
    assert_eq!(walk(3, &three_links()).unwrap().len(), 3);
    assert_eq!(walk(0, &three_links()), Err(ExtendedError::TooManyLinks));
}

#[test]
fn extended_junk_in_records_three_and_four() {
    for slot in [2usize, 3] {
        let mut b = ebr(Some((0x83, 1, 10)), None);
        put(&mut b, slot, 0x83, 5, 5);
        let mut w = ExtendedWalker::new(EXT_START, EXT_SIZE, 8).unwrap();
        assert_eq!(w.next(&b), Err(ExtendedError::JunkRecord { index: slot }));
    }
    // Junk in a single byte (a CHS field) is still junk.
    let mut b = ebr(Some((0x83, 1, 10)), None);
    b[446 + 48 + 1] = 1;
    let mut w = ExtendedWalker::new(EXT_START, EXT_SIZE, 8).unwrap();
    assert_eq!(w.next(&b), Err(ExtendedError::JunkRecord { index: 3 }));
}

#[test]
fn extended_truncated_and_bad_signature() {
    let good = ebr(Some((0x83, 1, 10)), None);
    let mut w = ExtendedWalker::new(EXT_START, EXT_SIZE, 8).unwrap();
    assert_eq!(
        w.next(&good[..511]),
        Err(ExtendedError::Sector(Error::TooShort { len: 511 }))
    );
    let mut bad = good;
    bad[511] = 0;
    let mut w = ExtendedWalker::new(EXT_START, EXT_SIZE, 8).unwrap();
    assert_eq!(
        w.next(&bad),
        Err(ExtendedError::Sector(Error::BadSignature))
    );
    // After an error the walker is finished.
    assert_eq!(w.next(&good), Err(ExtendedError::Finished));
}

#[test]
fn extended_bit_flip_sweep_never_panics() {
    let base = three_links();
    for i in 0..base.len() {
        for bit in 0..512 * 8 {
            let mut flipped = base.clone();
            flipped[i].1[bit / 8] ^= 1 << (bit % 8);
            // Only the absence of a panic is asserted; the walk is bounded by the cap.
            let _ = walk(8, &flipped);
        }
    }
}
