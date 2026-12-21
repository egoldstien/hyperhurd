//! GUID Partition Table (`gpt.*`, M1). Layouts: docs/sources.md.
//! Every row of this milestone is built; a row that is not gets an `#[ignore]`d stub named for its ROADMAP.md row id,
//! filled in when the row is built, never deleted.

use diskkit::Guid;
use diskkit::gpt::{Attributes, Copy, Entry, Error, Header, Used, examine, select};
use diskkit::probe::{
    BlockProbe, BlockSize, Defect, Protection, check_protective, probe_block, probe_block_size,
};

mod common;

// Every image below is hand-built from docs/sources.md (UEFI 2.10 Tables 5.5 and 5.6 offsets). The integer byte order
// (little-endian) and the CRC-32 variant are settled by a real Windows-written disk (docs/sources.md, Real-image check;
// `tests/real_image.rs`), not by the specification, which states neither.
const BLOCK: usize = 512;
const ESP: [u8; 16] = [
    0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11, 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B,
];

/// Bit-by-bit CRC-32 (reflected 0xEDB88320, init and final XOR 0xFFFFFFFF), written independently of the crate's table.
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

/// A 512-byte header read from LBA 1: 128 entries of 128 bytes at LBA 2, usable LBAs 34..=2047.
fn header_block() -> Vec<u8> {
    let mut b = vec![0u8; BLOCK];
    put(&mut b, 0, b"EFI PART");
    put(&mut b, 8, &0x0001_0000u32.to_le_bytes());
    put(&mut b, 12, &92u32.to_le_bytes());
    put(&mut b, 16, &0xAABB_CCDDu32.to_le_bytes());
    put(&mut b, 24, &1u64.to_le_bytes());
    put(&mut b, 32, &2047u64.to_le_bytes());
    put(&mut b, 40, &34u64.to_le_bytes());
    put(&mut b, 48, &2013u64.to_le_bytes());
    put(&mut b, 56, &[0x11; 16]);
    put(&mut b, 72, &2u64.to_le_bytes());
    put(&mut b, 80, &128u32.to_le_bytes());
    put(&mut b, 84, &128u32.to_le_bytes());
    put(&mut b, 88, &0x1234_5678u32.to_le_bytes());
    b
}

/// One 128-byte entry: ESP type, `StartingLBA` 40, `EndingLBA` 99, attributes 5, name "EFI".
fn entry_bytes() -> Vec<u8> {
    let mut e = vec![0u8; 128];
    put(&mut e, 0, &ESP);
    put(&mut e, 16, &[0x22; 16]);
    put(&mut e, 32, &40u64.to_le_bytes());
    put(&mut e, 40, &99u64.to_le_bytes());
    put(&mut e, 48, &5u64.to_le_bytes());
    for (i, c) in "EFI".encode_utf16().enumerate() {
        put(&mut e, 56 + 2 * i, &c.to_le_bytes());
    }
    e
}

#[test]
fn crc_published_vector() {
    // No specification publishes a GPT CRC vector (docs/sources.md), so the crate's table-driven CRC is checked against
    // an independent bit-by-bit reference; the variant itself is pinned by the env-gated real-image test.
    let mut data = Vec::new();
    for i in 0..600u32 {
        data.push(u8::try_from((i * 31 + 7) & 0xFF).unwrap());
    }
    for len in [0, 1, 3, 4, 7, 8, 92, 128, 599, 600] {
        assert_eq!(
            diskkit::crc::crc32(&data[..len]),
            crc_reference(&data[..len]),
            "len {len}"
        );
    }
    let split = diskkit::crc::Crc32::new()
        .update(&data[..100])
        .update(&data[100..])
        .finish();
    assert_eq!(split, diskkit::crc::crc32(&data));
}

#[test]
fn header_crc_zeroes_its_own_field() {
    // Hand-built: the stored CRC is computed by the reference over the header with the field zeroed.
    let mut b = header_block();
    put(&mut b, 16, &[0; 4]);
    let crc = crc_reference(&b[..92]);
    put(&mut b, 16, &crc.to_le_bytes());
    let h = Header::parse(&b, 1).unwrap();
    assert_eq!(h.header_crc32, crc);
    assert_eq!(h.verify_header_crc(&b), Ok(()));
    // Any byte of the first 92 changed, other than through a recomputed CRC, is a mismatch.
    for i in (0..92).filter(|i| !(16..20).contains(i)) {
        let mut c = b.clone();
        c[i] ^= 1;
        if let Ok(hc) = Header::parse(&c, 1) {
            assert_eq!(
                hc.verify_header_crc(&c),
                Err(Error::HeaderCrcMismatch),
                "byte {i}"
            );
        }
    }
    // A wrong stored value is a mismatch even when the bytes are untouched.
    let mut w = b.clone();
    put(&mut w, 16, &(crc ^ 1).to_le_bytes());
    assert_eq!(
        Header::parse(&w, 1).unwrap().verify_header_crc(&w),
        Err(Error::HeaderCrcMismatch)
    );
    // A slice shorter than HeaderSize cannot be checked.
    assert_eq!(h.verify_header_crc(&b[..91]), Err(Error::Truncated));
}

#[test]
fn guid_byte_order_esp_vector() {
    // Hand-built from UEFI 2.10 Table A.2 (`dd` at byte 0, `aa` at byte 3) and the ESP GUID of Table 5.7.
    let on_disk = [
        0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11, 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9,
        0x3B,
    ];
    let g = Guid::from_bytes(on_disk);
    assert_eq!(g.to_string(), "C12A7328-F81F-11D2-BA4B-00A0C93EC93B");
    let f = Guid::from_fields(
        0xC12A_7328,
        0xF81F,
        0x11D2,
        [0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B],
    );
    assert_eq!(f, g);
    assert_eq!(g.as_bytes(), &on_disk);
}

#[test]
fn zero_guid_is_unused() {
    assert!(Guid::ZERO.is_zero());
    assert!(Guid::default().is_zero());
    assert!(!Guid::from_bytes([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]).is_zero());
    assert_eq!(
        Guid::ZERO.to_string(),
        "00000000-0000-0000-0000-000000000000"
    );
}

#[test]
fn header_fields_at_offsets() {
    // Hand-built from Table 5.5: each field has a distinct value, so a wrong offset shows.
    let h = Header::parse(&header_block(), 1).unwrap();
    assert_eq!(h.header_size, 92);
    assert_eq!(h.header_crc32, 0xAABB_CCDD);
    assert_eq!(h.my_lba, 1);
    assert_eq!(h.alternate_lba, 2047);
    assert_eq!(h.first_usable_lba, 34);
    assert_eq!(h.last_usable_lba, 2013);
    assert_eq!(h.disk_guid, Guid::from_bytes([0x11; 16]));
    assert_eq!(h.partition_entry_lba, 2);
    assert_eq!(h.number_of_entries, 128);
    assert_eq!(h.size_of_entry, 128);
    assert_eq!(h.entry_array_crc32, 0x1234_5678);
    // Equal first and last usable LBA is allowed (LastUsableLBA is inclusive).
    let mut b = header_block();
    put(&mut b, 48, &34u64.to_le_bytes());
    assert!(Header::parse(&b, 1).is_ok());
}

#[test]
fn bad_signature_or_header_size_rejected() {
    let mut b = header_block();
    b[0] = b'X';
    assert_eq!(Header::parse(&b, 1), Err(Error::BadSignature));

    let mut b = header_block();
    put(&mut b, 8, &0x0002_0000u32.to_le_bytes());
    assert_eq!(Header::parse(&b, 1), Err(Error::BadRevision(0x0002_0000)));

    for size in [0u32, 91, 513, u32::MAX] {
        let mut b = header_block();
        put(&mut b, 12, &size.to_le_bytes());
        assert_eq!(Header::parse(&b, 1), Err(Error::BadHeaderSize(size)));
    }
    // 512 (the whole block) is the largest allowed size.
    let mut b = header_block();
    put(&mut b, 12, &512u32.to_le_bytes());
    assert!(Header::parse(&b, 1).is_ok());

    // Reserved fields: offset 20, and the tail after HeaderSize.
    let mut b = header_block();
    b[20] = 1;
    assert_eq!(Header::parse(&b, 1), Err(Error::ReservedNotZero));
    let mut b = header_block();
    b[511] = 1;
    assert_eq!(Header::parse(&b, 1), Err(Error::ReservedNotZero));

    // FirstUsableLBA above LastUsableLBA.
    let mut b = header_block();
    put(&mut b, 40, &2014u64.to_le_bytes());
    assert_eq!(Header::parse(&b, 1), Err(Error::BadUsableRange));

    // A block shorter than HeaderSize (even 92) is a bad size; an empty slice is truncated.
    assert_eq!(
        Header::parse(&header_block()[..91], 1),
        Err(Error::BadHeaderSize(92))
    );
    assert_eq!(Header::parse(&[], 1), Err(Error::Truncated));
    let mut b = header_block();
    put(&mut b, 12, &300u32.to_le_bytes());
    assert_eq!(Header::parse(&b[..200], 1), Err(Error::BadHeaderSize(300)));
}

#[test]
fn my_lba_must_match_where_it_was_read() {
    // The backup header sits at the last LBA with MyLBA and AlternateLBA swapped (5.3.1; hand-built).
    let mut b = header_block();
    put(&mut b, 24, &2047u64.to_le_bytes());
    put(&mut b, 32, &1u64.to_le_bytes());
    assert!(Header::parse(&b, 2047).is_ok());
    assert_eq!(
        Header::parse(&b, 1),
        Err(Error::MyLbaMismatch {
            expected: 1,
            found: 2047
        })
    );
    assert_eq!(
        Header::parse(&header_block(), 2047),
        Err(Error::MyLbaMismatch {
            expected: 2047,
            found: 1
        })
    );
}

/// An array of `n` entries of `size` bytes with the sample entry in slot 0.
fn array(n: usize, size: usize) -> Vec<u8> {
    let mut a = vec![0u8; n * size];
    a[..128].copy_from_slice(&entry_bytes());
    a
}

#[test]
fn entry_fields_at_offsets() {
    // Hand-built from Table 5.6; a 256-byte entry size checks that Reserved from 128 is stepped over.
    let h = Header::parse(&header_block(), 1).unwrap();
    let a = array(128, 128);
    let got: Vec<Entry> = h
        .entries(&a, 1 << 20)
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(got.len(), 1);
    let e = &got[0];
    assert_eq!(e.type_guid, Guid::from_bytes(ESP));
    assert_eq!(e.unique_guid, Guid::from_bytes([0x22; 16]));
    assert_eq!((e.starting_lba, e.ending_lba), (40, 99));
    assert_eq!(e.attributes, Attributes(5));
    assert_eq!(e.name_units(), &[0x45, 0x46, 0x49]);
    assert_eq!(e.name[3..], [0u16; 33]);

    let mut b = header_block();
    put(&mut b, 80, &4u32.to_le_bytes());
    put(&mut b, 84, &256u32.to_le_bytes());
    let h = Header::parse(&b, 1).unwrap();
    let mut a = array(4, 256);
    a[256..384].copy_from_slice(&entry_bytes());
    // Junk in the Reserved tail of entry 0 (offset 128 on) must be stepped over, not read as an entry.
    put(&mut a, 128, &[0xFF; 16]);
    let got: Vec<_> = h
        .entries(&a, 1 << 20)
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(got.len(), 2);
    assert_eq!(h.entry_array_range(1 << 20), Ok(0..1024));

    // A used entry outside the usable range, or ending before it starts, is an error item.
    for (start, end) in [(99u64, 40u64), (33, 99), (40, 2014)] {
        let mut a = array(128, 128);
        put(&mut a, 32, &start.to_le_bytes());
        put(&mut a, 40, &end.to_le_bytes());
        let h = Header::parse(&header_block(), 1).unwrap();
        let first = h.entries(&a, 1 << 20).unwrap().next().unwrap();
        assert_eq!(first, Err(Error::EntryOutOfRange));
    }
}

#[test]
fn entry_size_not_128_times_power_of_two_rejected() {
    for size in [0u32, 8, 64, 127, 129, 192, 384, 1000] {
        let mut b = header_block();
        put(&mut b, 84, &size.to_le_bytes());
        let h = Header::parse(&b, 1).unwrap();
        assert_eq!(
            h.entry_array_range(usize::MAX),
            Err(Error::BadEntrySize(size))
        );
        assert!(matches!(
            h.entries(&[], usize::MAX),
            Err(Error::BadEntrySize(_))
        ));
    }
    for size in [128u32, 256, 512, 4096] {
        let mut b = header_block();
        put(&mut b, 84, &size.to_le_bytes());
        assert!(
            Header::parse(&b, 1)
                .unwrap()
                .entry_array_range(usize::MAX)
                .is_ok()
        );
    }
}

#[test]
fn entry_array_count_over_cap_is_limit_error() {
    let mut b = header_block();
    put(&mut b, 80, &u32::MAX.to_le_bytes());
    put(&mut b, 84, &(1u32 << 31).to_le_bytes());
    let h = Header::parse(&b, 1).unwrap();
    // The huge claim fails against the cap and against a tiny slice without allocating.
    assert_eq!(h.entry_array_range(1 << 20), Err(Error::ArrayTooLarge));
    assert_eq!(
        h.entries(&[0; 16], 1 << 20).err(),
        Some(Error::ArrayTooLarge)
    );

    let h = Header::parse(&header_block(), 1).unwrap(); // 16384 bytes
    assert_eq!(h.entry_array_range(16383), Err(Error::ArrayTooLarge));
    assert_eq!(h.entry_array_range(16384), Ok(0..16384));
    // Under the cap but longer than the slice supplied.
    assert_eq!(
        h.entries(&[0; 16383], 16384).err(),
        Some(Error::ArrayTruncated)
    );
    assert!(h.entries(&[0; 16384], 16384).is_ok());
}

#[test]
fn unused_entries_are_skipped() {
    let h = Header::parse(&header_block(), 1).unwrap();
    let mut a = array(128, 128);
    // Slot 5 has a zero type GUID but junk elsewhere: still unused, never validated.
    put(&mut a, 5 * 128 + 32, &u64::MAX.to_le_bytes());
    // Slot 9 is a second used entry.
    a[9 * 128..10 * 128].copy_from_slice(&entry_bytes());
    let n = h.entries(&a, 1 << 20).unwrap().flatten().count();
    assert_eq!(n, 2);
    assert_eq!(h.entries(&vec![0; 16384], 1 << 20).unwrap().count(), 0);
}

#[test]
fn malformed_input_never_panics() {
    // Sweep: every truncation and every single-bit flip of a header and of an array.
    let hb = header_block();
    for len in 0..=hb.len() {
        let _ = Header::parse(&hb[..len], 1);
    }
    for bit in 0..hb.len() * 8 {
        let mut b = hb.clone();
        b[bit / 8] ^= 1 << (bit % 8);
        if let Ok(h) = Header::parse(&b, 1) {
            let _ = h.entry_array_range(1 << 20);
            let _ = h.entries(&array(128, 128), 1 << 20).map(Iterator::count);
        }
    }
    let h = Header::parse(&hb, 1).unwrap();
    let a = array(128, 128);
    for len in (0..=a.len()).step_by(7) {
        if let Ok(it) = h.entries(&a[..len], 1 << 20) {
            let _ = it.count();
        }
    }
    for bit in 0..256 * 8 {
        let mut b = a.clone();
        b[bit / 8] ^= 1 << (bit % 8);
        if let Ok(it) = h.entries(&b, 1 << 20) {
            let _ = it.count();
        }
    }
}

#[test]
fn entry_array_crc_mismatch_invalidates_header() {
    // Hand-built: 128 entries of 128 bytes, with slack after the array that the CRC must not cover.
    let mut arr = vec![0u8; 128 * 128 + 300];
    for (i, b) in arr[..128 * 128].iter_mut().enumerate() {
        *b = u8::try_from((i * 13 + 5) & 0xFF).unwrap();
    }
    let mut b = header_block();
    put(&mut b, 88, &crc_reference(&arr[..128 * 128]).to_le_bytes());
    let h = Header::parse(&b, 1).unwrap();
    assert_eq!(h.verify_array_crc(&arr, 1 << 20), Ok(()));
    arr[128 * 128 + 10] ^= 0xFF; // slack
    assert_eq!(h.verify_array_crc(&arr, 1 << 20), Ok(()));
    arr[5000] ^= 1; // covered
    assert_eq!(
        h.verify_array_crc(&arr, 1 << 20),
        Err(Error::ArrayCrcMismatch)
    );
    assert_eq!(
        h.verify_array_crc(&arr[..100], 1 << 20),
        Err(Error::ArrayTruncated)
    );
    assert_eq!(h.verify_array_crc(&arr, 100), Err(Error::ArrayTooLarge));
}

// gpt.backup. Hand-built from docs/sources.md (UEFI 2.10 5.3.2 and Table 5.5): a 64-block disk of 512-byte blocks,
// primary header at LBA 1, its array (4 entries of 128 bytes = one block) at LBA 2, usable LBAs 3..=60, backup array at
// LBA 61, backup header at LBA 63 (LBA 62 spare). CRCs come from `crc_reference`, not from the crate.
const DISK: u64 = 64;
const CAP: usize = 1 << 20;

struct Disk {
    p_block: Vec<u8>,
    p_array: Vec<u8>,
    b_block: Vec<u8>,
    b_array: Vec<u8>,
}

fn gpt_header(my: u64, alt: u64, entry_lba: u64, guid: u8, array: &[u8]) -> Vec<u8> {
    let mut b = header_block();
    put(&mut b, 24, &my.to_le_bytes());
    put(&mut b, 32, &alt.to_le_bytes());
    put(&mut b, 40, &3u64.to_le_bytes());
    put(&mut b, 48, &60u64.to_le_bytes());
    put(&mut b, 56, &[guid; 16]);
    put(&mut b, 72, &entry_lba.to_le_bytes());
    put(&mut b, 80, &4u32.to_le_bytes());
    put(&mut b, 84, &128u32.to_le_bytes());
    put(&mut b, 88, &crc_reference(&array[..512]).to_le_bytes());
    reseal(&mut b);
    b
}

/// Recomputes `HeaderCRC32` over the 92 header bytes after a field was edited.
fn reseal(b: &mut [u8]) {
    put(b, 16, &[0; 4]);
    let crc = crc_reference(&b[..92]);
    put(b, 16, &crc.to_le_bytes());
}

fn good_disk() -> Disk {
    let mut array = vec![0u8; 512];
    put(&mut array, 0, &entry_bytes());
    Disk {
        p_block: gpt_header(1, DISK - 1, 2, 0x11, &array),
        p_array: array.clone(),
        b_block: gpt_header(DISK - 1, 1, 61, 0x11, &array),
        b_array: array,
    }
}

fn run(d: &Disk) -> Result<diskkit::gpt::Selection, Error> {
    let p = Some(Copy {
        block: &d.p_block,
        array: &d.p_array,
    });
    let b = Some(Copy {
        block: &d.b_block,
        array: &d.b_array,
    });
    select(p, b, DISK, BLOCK, CAP)
}

#[test]
fn report_says_which_copy_and_whether_they_agree() {
    let d = good_disk();
    let s = run(&d).unwrap();
    assert_eq!(s.used, Used::Primary);
    assert_eq!(s.agree, Some(true));
    assert_eq!((s.primary_fault, s.backup_fault), (None, None));
    assert_eq!(s.header.my_lba, 1);

    // Both valid, different DiskGUID.
    let mut d = good_disk();
    d.b_block = gpt_header(DISK - 1, 1, 61, 0x99, &d.b_array);
    let s = run(&d).unwrap();
    assert_eq!((s.used, s.agree), (Used::Primary, Some(false)));

    // Both valid, array bytes differ (each copy's own CRC is correct for its own array).
    let mut d = good_disk();
    d.b_array[200] ^= 0x40;
    d.b_block = gpt_header(DISK - 1, 1, 61, 0x11, &d.b_array);
    let s = run(&d).unwrap();
    assert_eq!((s.used, s.agree), (Used::Primary, Some(false)));

    // Both valid, usable range differs.
    let mut d = good_disk();
    put(&mut d.b_block, 48, &59u64.to_le_bytes());
    reseal(&mut d.b_block);
    let s = run(&d).unwrap();
    assert_eq!((s.used, s.agree), (Used::Primary, Some(false)));

    // Backup bad: the primary alone is used and agreement is not reported.
    let mut d = good_disk();
    d.b_array[0] ^= 1; // array CRC no longer matches
    let s = run(&d).unwrap();
    assert_eq!((s.used, s.agree), (Used::PrimaryOnly, None));
    assert_eq!(s.backup_fault, Some(Error::ArrayCrcMismatch));
    assert_eq!(s.primary_fault, None);
}

#[test]
fn primary_bad_backup_good_uses_backup() {
    // Bad header CRC.
    let mut d = good_disk();
    d.p_block[50] ^= 1;
    let s = run(&d).unwrap();
    assert_eq!((s.used, s.agree), (Used::BackupOnly, None));
    assert_eq!(s.primary_fault, Some(Error::HeaderCrcMismatch));
    assert_eq!(s.backup_fault, None);
    assert_eq!(s.header.my_lba, DISK - 1);

    // Bad array CRC.
    let mut d = good_disk();
    d.p_array[3] ^= 1;
    let s = run(&d).unwrap();
    assert_eq!(s.used, Used::BackupOnly);
    assert_eq!(s.primary_fault, Some(Error::ArrayCrcMismatch));

    // Primary absent.
    let d = good_disk();
    let b = Some(Copy {
        block: &d.b_block,
        array: &d.b_array,
    });
    let s = select(None, b, DISK, BLOCK, CAP).unwrap();
    assert_eq!(s.used, Used::BackupOnly);
    assert_eq!(s.primary_fault, Some(Error::CopyAbsent));

    // AlternateLBA of the primary does not name the backup (CRC re-sealed so only that is wrong).
    let mut d = good_disk();
    put(&mut d.p_block, 32, &62u64.to_le_bytes());
    reseal(&mut d.p_block);
    let s = run(&d).unwrap();
    assert_eq!(s.used, Used::BackupOnly);
    assert_eq!(
        s.primary_fault,
        Some(Error::AlternateLbaMismatch {
            expected: DISK - 1,
            found: 62
        })
    );

    // Primary array reaching FirstUsableLBA (usable starts at 2, array occupies LBA 2).
    let mut d = good_disk();
    put(&mut d.p_block, 40, &2u64.to_le_bytes());
    reseal(&mut d.p_block);
    assert_eq!(run(&d).unwrap().primary_fault, Some(Error::ArrayMisplaced));

    // Primary array at the header's own LBA.
    let mut d = good_disk();
    put(&mut d.p_block, 72, &1u64.to_le_bytes());
    reseal(&mut d.p_block);
    assert_eq!(run(&d).unwrap().primary_fault, Some(Error::ArrayMisplaced));

    // Backup array position wrong: inside the usable range, and overlapping the backup header.
    for lba in [60u64, 63] {
        let mut d = good_disk();
        put(&mut d.b_block, 72, &lba.to_le_bytes());
        reseal(&mut d.b_block);
        let s = run(&d).unwrap();
        assert_eq!(s.used, Used::PrimaryOnly);
        assert_eq!(s.backup_fault, Some(Error::ArrayMisplaced));
    }

    // Backup's AlternateLBA wrong.
    let mut d = good_disk();
    put(&mut d.b_block, 32, &0u64.to_le_bytes());
    reseal(&mut d.b_block);
    assert_eq!(
        run(&d).unwrap().backup_fault,
        Some(Error::AlternateLbaMismatch {
            expected: 1,
            found: 0
        })
    );
}

#[test]
fn both_bad_is_no_gpt() {
    let mut d = good_disk();
    d.p_block[50] ^= 1;
    d.b_array[0] ^= 1;
    assert_eq!(run(&d).unwrap_err(), Error::NoValidGpt);
    assert_eq!(Error::NoValidGpt.to_string(), "neither GPT header is valid");
    // The reasons stay available to the caller through `examine`.
    let pc = Copy {
        block: &d.p_block,
        array: &d.p_array,
    };
    let bc = Copy {
        block: &d.b_block,
        array: &d.b_array,
    };
    let e = examine(Some(pc), Some(bc), DISK, BLOCK, CAP);
    assert_eq!(e.primary.unwrap_err(), Error::HeaderCrcMismatch);
    assert_eq!(e.backup.unwrap_err(), Error::ArrayCrcMismatch);
    // Neither supplied, a disk too small for two headers, and a zero block size.
    assert_eq!(select(None, None, DISK, BLOCK, CAP), Err(Error::NoValidGpt));
    let g = good_disk();
    let p = Some(Copy {
        block: &g.p_block,
        array: &g.p_array,
    });
    assert_eq!(select(p, p, 1, BLOCK, CAP), Err(Error::NoValidGpt));
    assert_eq!(select(p, p, DISK, 0, CAP), Err(Error::NoValidGpt));
    // The primary supplied as the backup too: its MyLBA is wrong for the backup slot.
    assert_eq!(
        select(p, p, DISK, BLOCK, CAP).unwrap().used,
        Used::PrimaryOnly
    );
    // A cap below the array size is a refusal, not an allocation.
    assert_eq!(select(p, p, DISK, BLOCK, 100), Err(Error::NoValidGpt));
}

#[test]
fn backup_selection_never_panics() {
    // Deterministic sweep: flip every byte of each header of a good disk, and truncate the slices.
    let g = good_disk();
    for i in 0..BLOCK {
        for which in 0..2 {
            let mut d = Disk {
                p_block: g.p_block.clone(),
                p_array: g.p_array.clone(),
                b_block: g.b_block.clone(),
                b_array: g.b_array.clone(),
            };
            let blk = if which == 0 {
                &mut d.p_block
            } else {
                &mut d.b_block
            };
            blk[i] = !blk[i];
            let _ = run(&d);
            let _ = examine(
                Some(Copy {
                    block: &d.p_block[..i],
                    array: &d.p_array[..i],
                }),
                Some(Copy {
                    block: &d.b_block[..i],
                    array: &d.b_array[..i],
                }),
                DISK,
                BLOCK,
                CAP,
            );
        }
    }
    // Absurd disk sizes and block sizes.
    for (disk, bs) in [(u64::MAX, 512), (2, 512), (0, 512), (DISK, usize::MAX)] {
        let p = Some(Copy {
            block: &g.p_block,
            array: &g.p_array,
        });
        let _ = select(p, p, disk, bs, usize::MAX);
    }
}

/// An all-zero 128-byte slot array of `n` slots with `(slot, start, end)` used entries written in. Hand-built from
/// docs/sources.md Table 5.6 (type GUID at 0, `StartingLBA` at 32, `EndingLBA` at 40); the usable range is 34..=2013.
fn ranges(n: usize, used: &[(usize, u64, u64)]) -> Vec<u8> {
    let mut a = vec![0u8; n * 128];
    for &(slot, start, end) in used {
        let mut e = entry_bytes();
        put(&mut e, 32, &start.to_le_bytes());
        put(&mut e, 40, &end.to_le_bytes());
        a[slot * 128..(slot + 1) * 128].copy_from_slice(&e);
    }
    a
}

fn overlap_of(a: &[u8]) -> Result<(), Error> {
    Header::parse(&header_block(), 1)
        .unwrap()
        .check_no_overlap(a, 1 << 20)
}

#[test]
fn overlapping_entries_rejected() {
    // Hand-built images (docs/sources.md, UEFI 2.10 5.3.1: ranges are inclusive, partitions may not overlap).
    // Adjacent: end + 1 == next start is fine, in either slot order.
    assert_eq!(
        overlap_of(&ranges(128, &[(0, 40, 99), (1, 100, 199)])),
        Ok(())
    );
    assert_eq!(
        overlap_of(&ranges(128, &[(0, 100, 199), (1, 40, 99)])),
        Ok(())
    );
    // One shared block (end == start) overlaps, in either order.
    let one = Err(Error::Overlap {
        first: 0,
        second: 1,
    });
    assert_eq!(
        overlap_of(&ranges(128, &[(0, 40, 100), (1, 100, 199)])),
        one
    );
    assert_eq!(
        overlap_of(&ranges(128, &[(0, 100, 199), (1, 40, 100)])),
        one
    );
    // Containment, both ways round, and identical ranges.
    assert_eq!(
        overlap_of(&ranges(128, &[(0, 40, 199), (1, 100, 120)])),
        one
    );
    assert_eq!(
        overlap_of(&ranges(128, &[(0, 100, 120), (1, 40, 199)])),
        one
    );
    assert_eq!(overlap_of(&ranges(128, &[(0, 40, 99), (1, 40, 99)])), one);
    // A single-block partition inside another.
    assert_eq!(overlap_of(&ranges(128, &[(0, 40, 99), (1, 50, 50)])), one);
    // Non-neighbouring indices: slot 0 and slot 6 collide; slots 1..=5 are unused or disjoint.
    let far = ranges(128, &[(0, 40, 99), (3, 200, 299), (6, 99, 150)]);
    assert_eq!(
        overlap_of(&far),
        Err(Error::Overlap {
            first: 0,
            second: 6
        })
    );
    // The neighbours here are disjoint from each other, only 1 and 5 collide.
    let far = ranges(
        128,
        &[(1, 300, 400), (2, 40, 99), (3, 100, 199), (5, 400, 500)],
    );
    assert_eq!(
        overlap_of(&far),
        Err(Error::Overlap {
            first: 1,
            second: 5
        })
    );
    // An unused slot (zero type GUID) that shares a range with a used one is ignored, junk and all.
    let mut a = ranges(128, &[(0, 40, 99)]);
    put(&mut a, 2 * 128 + 32, &40u64.to_le_bytes());
    put(&mut a, 2 * 128 + 40, &99u64.to_le_bytes());
    assert_eq!(overlap_of(&a), Ok(()));
    // No entries at all.
    assert_eq!(overlap_of(&ranges(128, &[])), Ok(()));
    // The entries iterator's own errors propagate: a used entry outside the usable range, and a short array.
    assert_eq!(
        overlap_of(&ranges(128, &[(0, 40, 99), (1, 10, 20)])),
        Err(Error::EntryOutOfRange)
    );
    assert_eq!(
        overlap_of(&ranges(128, &[(0, 40, 99)])[..500]),
        Err(Error::ArrayTruncated)
    );
    let h = Header::parse(&header_block(), 1).unwrap();
    assert_eq!(
        h.check_no_overlap(&ranges(128, &[]), 100),
        Err(Error::ArrayTooLarge)
    );
}

#[test]
fn overlap_check_never_panics() {
    // Sweep: every truncation of an overlapping array, and every single-bit flip of its first three slots.
    let h = Header::parse(&header_block(), 1).unwrap();
    let a = ranges(128, &[(0, 40, 99), (1, 90, 199), (9, 300, 400)]);
    for len in (0..=a.len()).step_by(5) {
        let _ = h.check_no_overlap(&a[..len], 1 << 20);
    }
    for bit in 0..3 * 128 * 8 {
        let mut b = a.clone();
        b[bit / 8] ^= 1 << (bit % 8);
        let _ = h.check_no_overlap(&b, 1 << 20);
    }
}

/// Slots in a deliberately scrambled order (a stride coprime to `n`), so sorted order never equals slot order.
fn scrambled(n: usize) -> Vec<usize> {
    (0..n).map(|i| (i * 4099 + 7) % n).collect()
}

fn big_header(n: u32, last_usable: u64) -> Header {
    let mut h = Header::parse(&header_block(), 1).unwrap();
    h.number_of_entries = n;
    h.last_usable_lba = last_usable;
    h
}

#[test]
fn check_no_overlap_scales_to_the_largest_arrays() {
    // gpt.overlap, audit finding: the pair scan re-parsed entries in its inner loop, 99 s in a debug build for 8192
    // disjoint entries. Hand-built: slot s holds blocks 34 + 10k ..= 43 + 10k, with k a scrambled rank.
    const N: usize = 8192;
    const N64: u64 = 8192;
    let h = big_header(8192, 34 + 10 * N64);
    let mut a = vec![0u8; N * 128];
    for (slot, k) in scrambled(N).into_iter().enumerate() {
        let start = 34 + 10 * k as u64;
        let mut e = entry_bytes();
        put(&mut e, 32, &start.to_le_bytes());
        put(&mut e, 40, &(start + 9).to_le_bytes());
        a[slot * 128..(slot + 1) * 128].copy_from_slice(&e);
    }
    let t = std::time::Instant::now();
    assert_eq!(h.check_no_overlap(&a, 1 << 20), Ok(()));
    // Loose: a debug build takes milliseconds; the quadratic scan took over a minute.
    assert!(t.elapsed().as_secs() < 10, "took {:?}", t.elapsed());
    // One collision at the far end of the sorted order is still found, and names the slots in increasing order.
    let (s0, s1) = (5usize, 6000usize);
    let src = a[s0 * 128 + 32..s0 * 128 + 48].to_vec();
    a[s1 * 128 + 32..s1 * 128 + 48].copy_from_slice(&src);
    assert_eq!(
        h.check_no_overlap(&a, 1 << 20),
        Err(Error::Overlap {
            first: s0,
            second: s1
        })
    );
}

#[test]
fn check_no_overlap_finds_every_shape_in_any_slot_order() {
    // Every pair is tried in both slot orders, with a disjoint bystander between them in slot order.
    type Span = (u64, u64);
    let shapes: [(Span, Span, bool); 8] = [
        ((40, 99), (40, 99), true),    // identical
        ((40, 199), (100, 120), true), // nested
        ((40, 199), (40, 120), true),  // nested, shared start
        ((40, 120), (100, 199), true), // partial
        ((40, 100), (100, 199), true), // one shared block
        ((40, 99), (100, 199), false), // adjacent
        ((40, 99), (101, 199), false), // gap
        ((50, 50), (50, 50), true),    // single block, identical
    ];
    for (x, y, overlaps) in shapes {
        for (p, q) in [(x, y), (y, x)] {
            for (sp, sq) in [(0usize, 9usize), (9, 0)] {
                let a = ranges(128, &[(sp, p.0, p.1), (4, 300, 400), (sq, q.0, q.1)]);
                let want = if overlaps {
                    Err(Error::Overlap {
                        first: sp.min(sq),
                        second: sp.max(sq),
                    })
                } else {
                    Ok(())
                };
                assert_eq!(overlap_of(&a), want, "{p:?} vs {q:?} in slots {sp},{sq}");
            }
        }
    }
    // Entry errors win over overlaps now that every slot is parsed first (documented on the method).
    let a = ranges(128, &[(0, 40, 99), (1, 50, 60), (2, 10, 20)]);
    assert_eq!(overlap_of(&a), Err(Error::EntryOutOfRange));
}

#[test]
fn attribute_bits_split() {
    let a = Attributes(0b101);
    assert!(a.required() && !a.no_block_io() && a.legacy_bios_bootable());
    assert!(Attributes(0b010).no_block_io());
    // Bits 3 to 47 are the undefined run; bit 3 and bit 47 are both inside it, bit 48 is not.
    assert_eq!(Attributes(1 << 3).undefined_bits(), 1);
    assert_eq!(Attributes(1 << 47).undefined_bits(), 1 << 44);
    assert_eq!(Attributes(1 << 48).undefined_bits(), 0);
    assert_eq!(Attributes(0x8001_0000_0000_0000).type_specific(), 0x8001);
    assert_eq!(Attributes(1 << 47).type_specific(), 0);
}

#[test]
fn undefined_attribute_bits_are_reported_not_refused() {
    // Table 5.8 (docs/sources.md): bits 3 to 47 are undefined and "must be zero"; this crate reports them and keeps
    // reading. Hand-built entries: bit 3, bit 47 and a mix with the named bits and the type-specific bits.
    let h = Header::parse(&header_block(), 1).unwrap();
    for (attrs, undefined) in [
        (1u64 << 3, 1u64),
        (1 << 47, 1 << 44),
        (0xFFFF_FFFF_FFF8, (1 << 45) - 1),
        (0x8000_0000_0000_0005 | (1 << 20), 1 << 17),
    ] {
        let mut a = array(128, 128);
        put(&mut a, 48, &attrs.to_le_bytes());
        let got: Vec<Entry> = h
            .entries(&a, 1 << 20)
            .unwrap()
            .map(|e| e.expect("an entry with undefined attribute bits is accepted"))
            .collect();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].attributes, Attributes(attrs));
        assert_eq!(got[0].attributes.undefined_bits(), undefined, "{attrs:#x}");
        assert!(got[0].attributes.undefined_bits() != 0);
        // The rest of the entry is read as usual.
        assert_eq!((got[0].starting_lba, got[0].ending_lba), (40, 99));
    }
}

// The four tests below build their images with `tests/common` (hand-built from docs/sources.md; no specification gives
// a vector). A 512-byte disk of 2048 blocks and a 4096-byte disk of 256 blocks are the same 1 MiB.

#[test]
fn the_same_disk_at_512_and_4096_bytes() {
    // docs/sources.md: minimum FirstUsableLBA is 34 for 512-byte blocks and 6 for 4096-byte blocks; the 16,384-byte
    // entry array is the same bytes, so LBAs scale with the block size.
    for (bs, total, first_usable, size) in [
        (512usize, 2048u64, 34u64, BlockSize::B512),
        (4096, 256, 6, BlockSize::B4096),
    ] {
        let disk = common::gpt_disk_prefix(bs, total);
        let h = Header::parse(&disk[bs..2 * bs], 1).unwrap();
        assert_eq!(h.alternate_lba, total - 1);
        assert_eq!(h.first_usable_lba, first_usable);
        assert_eq!(h.partition_entry_lba, 2);
        assert_eq!(probe_block_size(&disk), Some(size));
        assert_eq!(check_protective(&disk), Protection::Protective);
        // The same bytes read at the other block size are not a header.
        let other = if bs == 512 { 4096 } else { 512 };
        assert!(Header::parse(&disk[other..2 * other], 1).is_err());
    }
}

#[test]
fn probe_tries_512_then_4096() {
    // Nothing, an MBR only, and a header with the wrong MyLBA: no block size.
    assert_eq!(probe_block_size(&[]), None);
    assert_eq!(probe_block_size(&[0u8; 8192]), None);
    let mut mbr_only = vec![0u8; 8192];
    mbr_only[..512].copy_from_slice(&common::protective_mbr(2048));
    assert_eq!(probe_block_size(&mbr_only), None);
    let mut wrong_lba = common::gpt_disk_prefix(4096, 256);
    wrong_lba[4096 + 24] = 2; // MyLBA 2, read from LBA 1
    assert_eq!(probe_block_size(&wrong_lba), None);

    // Only 512 parses; a prefix of just two blocks is enough.
    let d512 = common::gpt_disk_prefix(512, 2048);
    assert_eq!(probe_block_size(&d512[..1024]), Some(BlockSize::B512));
    // Only 4096 parses; a prefix that cuts the second block short is not enough.
    let d4096 = common::gpt_disk_prefix(4096, 256);
    assert_eq!(probe_block_size(&d4096), Some(BlockSize::B4096));
    assert_eq!(probe_block_size(&d4096[..8191]), None);

    // Both parse and both CRCs pass: 512 is reported (documented order, not a judgment).
    let mut both = d512.clone();
    both[4096..8192].copy_from_slice(&common::gpt_header_block(4096, 256));
    assert_eq!(probe_block_size(&both), Some(BlockSize::B512));
}

#[test]
fn protective_mbr_record_checked() {
    use common::{blank_mbr, protective_mbr, put_record};
    assert_eq!(
        check_protective(&protective_mbr(2048)),
        Protection::Protective
    );
    // A disk too big for 32 bits carries 0xFFFFFFFF (Table 5.4); SizeInLBA is not checked.
    assert_eq!(
        check_protective(&protective_mbr(1 << 40)),
        Protection::Protective
    );
    // Bytes past 511 are ignored.
    let mut long = protective_mbr(2048).to_vec();
    long.extend_from_slice(&[0xFF; 3584]);
    assert_eq!(check_protective(&long), Protection::Protective);

    let mut b = protective_mbr(2048);
    b[446 + 8] = 2; // StartingLBA 2
    assert_eq!(
        check_protective(&b),
        Protection::Malformed(Defect::StartNotLba1 { found: 2 })
    );
    let mut b = protective_mbr(2048);
    b[440] = 1; // UniqueMBRDiskSignature must be zero
    assert_eq!(
        check_protective(&b),
        Protection::Malformed(Defect::DiskSignatureNotZero)
    );
    let mut b = protective_mbr(2048);
    b[445] = 1; // Unknown must be zero
    assert_eq!(
        check_protective(&b),
        Protection::Malformed(Defect::UnknownNotZero)
    );
    let mut b = protective_mbr(2048);
    b[446 + 32 + 1] = 7; // record 2: a stray CHS byte, OSType 0 and size 0, so unused but not zero
    assert_eq!(
        check_protective(&b),
        Protection::Malformed(Defect::OtherRecordNotZero { index: 2 })
    );

    // A real MBR has no 0xEE record.
    let mut real = blank_mbr();
    put_record(&mut real, 0, 0x83, 2048, 1000);
    assert_eq!(check_protective(&real), Protection::NotProtective);
    assert_eq!(check_protective(&blank_mbr()), Protection::NotProtective);
    // A protective record next to a used record is a hybrid, not guessed at; so are two used 0xEE records.
    let mut hybrid = protective_mbr(2048);
    put_record(&mut hybrid, 1, 0x83, 2048, 1000);
    assert_eq!(check_protective(&hybrid), Protection::Hybrid);
    let mut two = protective_mbr(2048);
    put_record(&mut two, 3, 0xEE, 1, 5);
    assert_eq!(check_protective(&two), Protection::Hybrid);
}

#[test]
fn missing_protective_mbr_is_reported() {
    // Not fatal: a verdict, never a panic or an error type.
    assert_eq!(check_protective(&[]), Protection::Missing);
    assert_eq!(check_protective(&[0u8; 512]), Protection::Missing);
    let p = common::protective_mbr(2048);
    assert_eq!(check_protective(&p[..511]), Protection::Missing);
    let mut swapped = p;
    swapped.swap(510, 511); // 0x55AA is not 0xAA55
    assert_eq!(check_protective(&swapped), Protection::Missing);
    let mut half = p;
    half[511] = 0;
    assert_eq!(check_protective(&half), Protection::Missing);
}

#[test]
fn probe_prefers_a_header_whose_crc_verifies() {
    let found = |size, header_crc_ok| {
        Some(BlockProbe {
            size,
            header_crc_ok,
        })
    };
    let d512 = common::gpt_disk_prefix(512, 2048);
    let d4096 = common::gpt_disk_prefix(4096, 256);
    assert_eq!(probe_block(&d512), found(BlockSize::B512, true));
    assert_eq!(probe_block(&d4096), found(BlockSize::B4096, true));

    // A header at both sizes, the 512 one damaged (FirstUsableLBA changed, inside the CRC): the verified 4096 wins.
    let mut both = d512.clone();
    both[4096..8192].copy_from_slice(&common::gpt_header_block(4096, 256));
    both[512 + 40] ^= 1;
    assert_eq!(probe_block(&both), found(BlockSize::B4096, true));
    assert_eq!(probe_block_size(&both), Some(BlockSize::B4096));

    // The only candidate is damaged: still reported, and marked, so that the backup copy can be reached.
    for (disk, bs, size) in [
        (&d512, 512, BlockSize::B512),
        (&d4096, 4096, BlockSize::B4096),
    ] {
        let mut bad = disk.clone();
        bad[bs + 40] ^= 1;
        assert_eq!(probe_block(&bad), found(size, false));
    }
    // Both damaged: 512 then 4096.
    both[4096 + 40] ^= 1;
    assert_eq!(probe_block(&both), found(BlockSize::B512, false));
    assert_eq!(probe_block(&[0u8; 8192]), None);
}

/// A disk with 4096-byte blocks written by `sfdisk`, not by this project (`tests/common/gpt4096/mod.rs`).
#[test]
fn sfdisk_written_4096_byte_disk() {
    use common::gpt4096::{BLOCK, LEN, image};
    use diskkit::Guid;
    use diskkit::gpt::Used;
    use diskkit::readers::{GptCaps, read_gpt, read_gpt_probing};

    let disk = image();
    assert_eq!(check_protective(&disk), Protection::Protective);
    assert_eq!(
        probe_block(&disk[..8192]),
        Some(BlockProbe {
            size: BlockSize::B4096,
            header_crc_ok: true,
        })
    );
    // Read at 512 it is not a GPT.
    assert!(Header::parse(&disk[512..1024], 1).is_err());
    assert!(read_gpt(&disk[..], 512, GptCaps::default()).is_err());

    let (size, table) = read_gpt_probing(&disk[..], GptCaps::default()).unwrap();
    assert_eq!(size, BlockSize::B4096);
    assert_eq!(table.used, Used::Primary);
    assert_eq!(table.agree, Some(true));
    let h = table.header;
    assert_eq!(h.alternate_lba, (LEN / BLOCK) as u64 - 1);
    assert_eq!((h.first_usable_lba, h.last_usable_lba), (256, 2042));
    assert_eq!(
        h.disk_guid,
        Guid::from_fields(
            0x1111_1111,
            0x2222,
            0x3333,
            [0x44, 0x44, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55]
        )
    );

    // LBAs count 4096-byte blocks: start 256 is byte 1 MiB, 512 blocks are 2 MiB.
    let mib = 1024 * 1024;
    let ranges: Vec<(u64, u64)> = table
        .partitions
        .iter()
        .map(|(_, r)| (r.offset, r.len))
        .collect();
    assert_eq!(ranges, [(mib, 2 * mib), (3 * mib, 4 * mib)]);
    let names: Vec<String> = table
        .partitions
        .iter()
        .map(|(e, _)| String::from_utf16(e.name_units()).unwrap())
        .collect();
    assert_eq!(names, ["diskkit-esp", "diskkit-data"]);
    let (esp, _) = &table.partitions[0];
    let (data, _) = &table.partitions[1];
    assert_eq!(
        esp.type_guid,
        Guid::from_fields(
            0xC12A_7328,
            0xF81F,
            0x11D2,
            [0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B]
        )
    );
    // attrs="RequiredPartition GUID:63" is bit 0 and bit 63.
    assert!(!esp.attributes.required());
    assert!(data.attributes.required());
    assert_eq!(data.attributes.type_specific(), 0x8000);

    // A damaged primary header: the size is still found (unverified) and the backup is used.
    let mut bad = disk.clone();
    bad[BLOCK + 40] ^= 1;
    let (size, table) = read_gpt_probing(&bad[..], GptCaps::default()).unwrap();
    assert_eq!(size, BlockSize::B4096);
    assert_eq!(table.used, Used::BackupOnly);
    assert_eq!(table.partitions.len(), 2);
}
