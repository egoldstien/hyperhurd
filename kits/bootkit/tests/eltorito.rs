//! Built rows have tests; the others are stubs that stay `#[ignore]` with their row id until built, never deleted.
//! Vectors are built by hand from the figures of the El Torito specification (docs/sources.md), not captured.

use bootkit::eltorito::{self, ElToritoError, End, Entry};

fn boot_record(catalog: u32) -> Vec<u8> {
    let mut d = vec![0u8; 2048];
    d[1..6].copy_from_slice(b"CD001");
    d[6] = 1;
    d[7..30].copy_from_slice(b"EL TORITO SPECIFICATION");
    d[0x47..0x4B].copy_from_slice(&catalog.to_le_bytes());
    d
}

fn validation(platform: u8) -> [u8; 32] {
    let mut r = [0u8; 32];
    r[0] = 1;
    r[1] = platform;
    r[4..11].copy_from_slice(b"ACME CD");
    r[0x1E] = 0x55;
    r[0x1F] = 0xAA;
    let sum = r.chunks_exact(2).fold(0u16, |a, w| {
        a.wrapping_add(u16::from_le_bytes([w[0], w[1]]))
    });
    r[0x1C..0x1E].copy_from_slice(&0u16.wrapping_sub(sum).to_le_bytes());
    r
}

fn boot_entry(indicator: u8, media: u8, segment: u16, count: u16, rba: u32) -> [u8; 32] {
    let mut r = [0u8; 32];
    r[0] = indicator;
    r[1] = media;
    r[2..4].copy_from_slice(&segment.to_le_bytes());
    r[4] = 0xEF;
    r[6..8].copy_from_slice(&count.to_le_bytes());
    r[8..12].copy_from_slice(&rba.to_le_bytes());
    r
}

#[test]
fn eltorito_record() {
    let d = boot_record(0x1234);
    assert_eq!(
        eltorito::parse_boot_record(&d).unwrap().catalog_sector,
        0x1234
    );
    for (offset, value) in [(0usize, 1u8), (1, b'X'), (6, 2), (7, b'e'), (0x26, 1)] {
        let mut bad = d.clone();
        bad[offset] = value;
        assert_eq!(
            eltorito::parse_boot_record(&bad),
            Err(ElToritoError::NotBootRecord),
            "offset {offset}"
        );
    }
    assert_eq!(
        eltorito::parse_boot_record(&d[..0x4A]),
        Err(ElToritoError::TooShort)
    );
    assert!(eltorito::parse_boot_record(&d[..0x4B]).is_ok());
}

#[test]
fn eltorito_validation() {
    let v = validation(0);
    let cat = eltorito::parse_catalog(&v).unwrap();
    assert_eq!(cat.validation.platform_id, 0);
    assert_eq!(&cat.validation.id_string[..7], b"ACME CD");
    assert_eq!(cat.entries.len(), 0);
    for (offset, value) in [(0usize, 2u8), (0x1E, 0x56), (0x1F, 0xAB), (4, b'Z')] {
        let mut bad = v;
        bad[offset] = value;
        assert_eq!(
            eltorito::parse_catalog(&bad),
            Err(ElToritoError::BadValidation),
            "offset {offset}"
        );
    }
    assert_eq!(
        eltorito::parse_catalog(&v[..31]),
        Err(ElToritoError::TooShort)
    );
}

#[test]
fn eltorito_entry() {
    let mut cat = validation(0).to_vec();
    cat.extend_from_slice(&boot_entry(0x88, 0x04, 0, 4, 27));
    let c = eltorito::parse_catalog(&cat).unwrap();
    assert_eq!(c.entries.len(), 1);
    let Entry::Boot(b) = c.entries[0] else {
        panic!("boot entry expected")
    };
    assert_eq!(
        (
            b.indicator,
            b.media_type,
            b.load_segment,
            b.sector_count,
            b.load_rba
        ),
        (0x88, 4, 0, 4, 27)
    );
    assert_eq!(b.system_type, 0xEF);
    assert!(!b.is_section_entry && b.selection_criteria_type.is_none() && !b.continuation);
    assert!(!b.atapi_driver && !b.scsi_driver && b.selection_criteria.is_none());
    assert_eq!(c.end, End::EndOfData);

    // a not-bootable default entry, a segment, and the reserved high nibble of the media byte
    let mut cat2 = validation(0).to_vec();
    let mut reserved = boot_entry(0x00, 0xF2, 0x07C0, 2880, 99);
    reserved[12..].fill(0xA5); // unused in the Initial/Default entry
    cat2.extend_from_slice(&reserved);
    let Entry::Boot(n) = eltorito::parse_catalog(&cat2).unwrap().entries[0] else {
        panic!()
    };
    assert_eq!(
        (
            n.indicator,
            n.media_type,
            n.load_segment,
            n.sector_count,
            n.load_rba
        ),
        (0, 2, 0x07C0, 2880, 99)
    );
    // Figure 3 reserves bits 4 to 7 and bytes 0C to 1F of the default entry: none of them is reported
    assert!(!n.continuation && !n.atapi_driver && !n.scsi_driver);
    assert_eq!(
        (n.selection_criteria_type, n.selection_criteria),
        (None, None)
    );
}

#[test]
fn eltorito_section_entry_bits_and_criteria() {
    let mut header = [0u8; 32];
    header[0] = 0x91;
    header[2] = 3;
    let mut cat = validation(0).to_vec();
    cat.extend_from_slice(&boot_entry(0x88, 0, 0, 4, 20));
    cat.extend_from_slice(&header);
    let mut atapi = boot_entry(0x88, 0x40, 0, 1, 30);
    atapi[12] = 1;
    for (b, v) in atapi[13..].iter_mut().zip(0x10u8..) {
        *b = v;
    }
    cat.extend_from_slice(&atapi);
    cat.extend_from_slice(&boot_entry(0x88, 0x80, 0, 1, 31));
    cat.extend_from_slice(&boot_entry(0x00, 0x14, 0, 1, 32)); // bit 4 is reserved
    let c = eltorito::parse_catalog(&cat).unwrap();
    assert_eq!((c.entries.len(), c.end), (5, End::FinalHeader));
    let section = |i: usize| match c.entries.get(i) {
        Some(Entry::Boot(b)) => *b,
        other => panic!("boot entry expected: {other:?}"),
    };
    let a = section(2);
    assert_eq!(
        (a.media_type, a.continuation, a.atapi_driver, a.scsi_driver),
        (0, false, true, false)
    );
    assert_eq!(a.selection_criteria_type, Some(1));
    let criteria: [u8; eltorito::SELECTION_CRITERIA_LEN] =
        core::array::from_fn(|i| 0x10 + u8::try_from(i).unwrap());
    assert_eq!(a.selection_criteria, Some(criteria));
    let s = section(3);
    assert_eq!(
        (s.continuation, s.atapi_driver, s.scsi_driver),
        (false, false, true)
    );
    assert_eq!(s.selection_criteria_type, Some(0));
    assert_eq!(s.selection_criteria, Some([0; 19]));
    let r = section(4);
    assert_eq!(
        (r.media_type, r.continuation, r.atapi_driver, r.scsi_driver),
        (4, false, false, false)
    );
}

/// Policy: section 4.3 calls every indicator other than 0x88 not bootable, the parser ends instead.
#[test]
fn eltorito_other_indicators_end_the_catalog() {
    let mut default = validation(0).to_vec();
    default.extend_from_slice(&boot_entry(0x01, 0, 0, 4, 20));
    let c = eltorito::parse_catalog(&default).unwrap();
    assert_eq!((c.entries.len(), c.end), (0, End::Unexpected(0x01)));
    let mut header = [0u8; 32];
    header[0] = 0x91;
    header[2] = 1;
    let mut section = validation(0).to_vec();
    section.extend_from_slice(&boot_entry(0x88, 0, 0, 4, 20));
    section.extend_from_slice(&header);
    section.extend_from_slice(&boot_entry(0x80, 0, 0, 1, 30));
    let c = eltorito::parse_catalog(&section).unwrap();
    assert_eq!((c.entries.len(), c.end), (2, End::Unexpected(0x80)));
}

#[test]
fn eltorito_stops_where_the_structure_ends() {
    let mut cat = validation(0).to_vec();
    cat.extend_from_slice(&boot_entry(0x88, 0, 0, 4, 20));
    cat.extend_from_slice(&[0xEB; 32]); // unrelated data right after the default entry
    let c = eltorito::parse_catalog(&cat).unwrap();
    assert_eq!(c.entries.len(), 1);
    assert_eq!(c.end, End::Unexpected(0xEB));
    let mut zero = validation(0).to_vec();
    zero.extend_from_slice(&boot_entry(0x88, 0, 0, 4, 20));
    zero.extend_from_slice(&[0u8; 32]);
    zero.extend_from_slice(&boot_entry(0x88, 0, 0, 4, 20));
    let c = eltorito::parse_catalog(&zero).unwrap();
    assert_eq!((c.entries.len(), c.end), (1, End::ZeroRecord));
}

#[test]
fn eltorito_section() {
    let mut header = [0u8; 32];
    header[0] = 0x91;
    header[2] = 2;
    header[4..8].copy_from_slice(b"LANG");
    let mut ext_more = [0u8; 32];
    ext_more[0] = 0x44;
    ext_more[1] = 0x20;
    let mut ext_last = [0u8; 32];
    ext_last[0] = 0x44;
    let mut cat = validation(0).to_vec();
    cat.extend_from_slice(&boot_entry(0x88, 0, 0, 4, 20)); // initial/default
    cat.extend_from_slice(&header);
    let mut sec = boot_entry(0x88, 0x20, 0, 1, 30);
    sec[12] = 1;
    cat.extend_from_slice(&sec);
    cat.extend_from_slice(&ext_more);
    cat.extend_from_slice(&ext_last);
    cat.extend_from_slice(&boot_entry(0x88, 0, 0, 1, 40));
    cat.extend_from_slice(&[0x77; 32]); // after the final header's entries: not part of the catalog
    let c = eltorito::parse_catalog(&cat).unwrap();
    assert_eq!(c.entries.len(), 6);
    assert_eq!(c.end, End::FinalHeader);
    let Entry::Boot(d) = c.entries[0] else {
        panic!()
    };
    assert!(!d.is_section_entry);
    let Entry::Header(h) = c.entries[1] else {
        panic!()
    };
    assert_eq!((h.indicator, h.entry_count, h.platform_id), (0x91, 2, 0));
    assert_eq!(&h.id_string[..4], b"LANG");
    let Entry::Boot(s1) = c.entries[2] else {
        panic!()
    };
    assert!(s1.is_section_entry && s1.continuation);
    assert_eq!(s1.selection_criteria_type, Some(1));
    assert_eq!(c.entries[3], Entry::Extension { more: true });
    assert_eq!(c.entries[4], Entry::Extension { more: false });
    let Entry::Boot(s2) = c.entries[5] else {
        panic!()
    };
    assert!(s2.is_section_entry);
    assert_eq!(s2.load_rba, 40);

    // a non-final header (0x90) with one entry, then a final header with none
    let mut h1 = [0u8; 32];
    h1[0] = 0x90;
    h1[2] = 1;
    let mut h2 = [0u8; 32];
    h2[0] = 0x91;
    let mut two = validation(0).to_vec();
    two.extend_from_slice(&boot_entry(0x88, 0, 0, 4, 20));
    two.extend_from_slice(&h1);
    two.extend_from_slice(&boot_entry(0x88, 0, 0, 1, 31));
    two.extend_from_slice(&h2);
    let c = eltorito::parse_catalog(&two).unwrap();
    assert_eq!((c.entries.len(), c.end), (4, End::FinalHeader));

    // a header that promises two entries and the data ends after one
    let mut short = validation(0).to_vec();
    short.extend_from_slice(&boot_entry(0x88, 0, 0, 4, 20));
    short.extend_from_slice(&header);
    short.extend_from_slice(&boot_entry(0x88, 0, 0, 1, 30));
    let c = eltorito::parse_catalog(&short).unwrap();
    assert_eq!((c.entries.len(), c.end), (3, End::EndOfData));
}

#[test]
fn eltorito_hostile() {
    let mut cat = validation(0).to_vec();
    for i in 0u8..40 {
        let mut r = [0u8; 32];
        r[0] = [0x88, 0x90, 0x91, 0x44, 0x00, 0x13][usize::from(i) % 6];
        r[2] = 0xFF;
        r[3] = 0xFF;
        r[12] = i;
        cat.extend_from_slice(&r);
    }
    let rec = boot_record(u32::MAX);
    for n in 0..=cat.len() {
        let _ = eltorito::parse_catalog(&cat[..n]);
    }
    for n in 0..=rec.len() {
        let _ = eltorito::parse_boot_record(&rec[..n]);
    }
    // a header that claims 65535 entries does not allocate or loop past the data
    assert!(eltorito::parse_catalog(&cat).unwrap().entries.len() <= 40);
    assert_eq!(
        eltorito::parse_boot_record(&rec).unwrap().catalog_sector,
        u32::MAX
    );
}
