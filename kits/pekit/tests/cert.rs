//! Tests for the attribute certificate table rows of `ROADMAP.md` (`cert.*`). Images are hand-built from
//! `docs/sources.md` (P18 to P22); none is from a real file.

#![allow(clippy::single_range_in_vec_init)] // the API takes a slice of ranges

use pekit::cert::{
    CertificateTable, WIN_CERT_REVISION_1_0, WIN_CERT_REVISION_2_0, WIN_CERT_TYPE_PKCS_SIGNED_DATA,
    WIN_CERT_TYPE_X509,
};
use pekit::{Error, Limits};

/// One `WIN_CERTIFICATE` (P19): dwLength (header and padding included, P21), revision, type, blob, zero padding.
fn entry(revision: u16, ty: u16, blob: &[u8]) -> Vec<u8> {
    let mut len = 8 + blob.len();
    len += (8 - (len & 7)) & 7;
    let mut v = Vec::new();
    v.extend_from_slice(&u32::try_from(len).unwrap().to_le_bytes());
    v.extend_from_slice(&revision.to_le_bytes());
    v.extend_from_slice(&ty.to_le_bytes());
    v.extend_from_slice(blob);
    v.resize(len, 0);
    v
}

/// A file of `prefix` filler bytes, then the table, then `suffix` filler bytes.
fn image(prefix: usize, table: &[u8], suffix: usize) -> Vec<u8> {
    let mut v = vec![0xEE; prefix];
    v.extend_from_slice(table);
    v.extend(std::iter::repeat_n(0xDD, suffix));
    v
}

fn size_of(table: &[u8]) -> u32 {
    u32::try_from(table.len()).unwrap()
}

#[test]
fn address_is_a_file_offset() {
    let t = entry(
        WIN_CERT_REVISION_2_0,
        WIN_CERT_TYPE_PKCS_SIGNED_DATA,
        b"abcdefgh",
    );
    let buf = image(0x40, &t, 0);
    let table = CertificateTable::parse(&buf, 0x40, size_of(&t), &Limits::default())
        .unwrap()
        .unwrap();
    assert_eq!(table.start(), 0x40);
    assert_eq!(table.end(), 0x40 + t.len() as u64);
    assert_eq!(table.entries()[0].entry_offset(), 0x40);
    assert_eq!(table.entries()[0].blob(), b"abcdefgh");
    // The same bytes read at offset 0 are the filler, whose dwLength is 0xEEEEEEEE: not a table.
    assert!(CertificateTable::parse(&buf, 0, size_of(&t), &Limits::default()).is_err());
}

#[test]
fn size_zero_is_no_table() {
    let buf = [0u8; 16];
    assert_eq!(
        CertificateTable::parse(&buf, 0xFFFF_FFFF, 0, &Limits::default()),
        Ok(None)
    );
}

#[test]
fn table_past_the_buffer_is_refused() {
    let t = entry(
        WIN_CERT_REVISION_2_0,
        WIN_CERT_TYPE_PKCS_SIGNED_DATA,
        &[1; 24],
    );
    let buf = image(0, &t, 0);
    let limits = Limits::default();
    // Size one byte too large.
    assert_eq!(
        CertificateTable::parse(&buf, 0, size_of(&t) + 1, &limits),
        Err(Error::Truncated)
    );
    // Offset moved so the end is past the buffer.
    assert_eq!(
        CertificateTable::parse(&buf, 8, size_of(&t), &limits),
        Err(Error::Truncated)
    );
    // Offset plus size beyond u32 must not wrap.
    assert!(CertificateTable::parse(&buf, u32::MAX, 16, &limits).is_err());
}

#[test]
fn two_entries_walk_to_the_directory_size() {
    let mut t = entry(
        WIN_CERT_REVISION_2_0,
        WIN_CERT_TYPE_PKCS_SIGNED_DATA,
        &[1; 16],
    );
    let second_at = t.len();
    t.extend(entry(WIN_CERT_REVISION_1_0, WIN_CERT_TYPE_X509, &[2; 32]));
    let buf = image(0x20, &t, 5);
    let table = CertificateTable::parse(&buf, 0x20, size_of(&t), &Limits::default())
        .unwrap()
        .unwrap();
    assert_eq!(table.len(), 2);
    assert!(!table.is_empty());
    assert_eq!(table.size(), size_of(&t));
    let e = table.entries();
    assert_eq!(e[0].entry_offset(), 0x20);
    assert_eq!(e[0].length(), 24);
    assert_eq!(e[1].entry_offset(), 0x20 + second_at as u64);
    assert_eq!(e[1].length(), 40);
    assert_eq!(e[1].blob(), &[2u8; 32][..]);
}

#[test]
fn sum_mismatch_is_corrupt() {
    let mut t = entry(
        WIN_CERT_REVISION_2_0,
        WIN_CERT_TYPE_PKCS_SIGNED_DATA,
        &[1; 16],
    );
    t.extend(entry(
        WIN_CERT_REVISION_2_0,
        WIN_CERT_TYPE_PKCS_SIGNED_DATA,
        &[2; 16],
    ));
    let buf = image(0, &t, 64);
    let limits = Limits::default();
    let full = size_of(&t);
    // Overshoot: Size ends inside the second entry.
    assert!(matches!(
        CertificateTable::parse(&buf, 0, full - 8, &limits),
        Err(Error::Invalid(_))
    ));
    // Short sum: Size runs past the last entry into trailing bytes (0xDD filler, a huge dwLength).
    assert!(matches!(
        CertificateTable::parse(&buf, 0, full + 8, &limits),
        Err(Error::Invalid(_))
    ));
    // Short sum with an exactly-fitting trailing fragment of fewer than 8 bytes.
    assert!(matches!(
        CertificateTable::parse(&buf, 0, full + 4, &limits),
        Err(Error::Invalid(_))
    ));
}

#[test]
fn length_below_eight_is_refused() {
    let limits = Limits::default();
    for bad in [0u32, 1, 7] {
        let mut t = entry(
            WIN_CERT_REVISION_2_0,
            WIN_CERT_TYPE_PKCS_SIGNED_DATA,
            &[1; 8],
        );
        t[0..4].copy_from_slice(&bad.to_le_bytes());
        let buf = image(0, &t, 0);
        assert!(
            matches!(
                CertificateTable::parse(&buf, 0, size_of(&t), &limits),
                Err(Error::Invalid(_))
            ),
            "dwLength {bad}"
        );
    }
}

#[test]
fn padding_rounds_to_eight() {
    // dwLength 13 (not a multiple of 8) is followed by 3 bytes of padding; the next entry is at +16.
    let mut t = vec![0u8; 16];
    t[0..4].copy_from_slice(&13u32.to_le_bytes());
    t[4..6].copy_from_slice(&WIN_CERT_REVISION_2_0.to_le_bytes());
    t[6..8].copy_from_slice(&WIN_CERT_TYPE_PKCS_SIGNED_DATA.to_le_bytes());
    t[8..13].copy_from_slice(b"hello");
    t.extend(entry(
        WIN_CERT_REVISION_2_0,
        WIN_CERT_TYPE_PKCS_SIGNED_DATA,
        b"world",
    ));
    let buf = image(0, &t, 0);
    let table = CertificateTable::parse(&buf, 0, size_of(&t), &Limits::default())
        .unwrap()
        .unwrap();
    assert_eq!(table.len(), 2);
    assert_eq!(table.entries()[0].length(), 13);
    assert_eq!(table.entries()[0].blob(), b"hello");
    assert_eq!(table.entries()[1].entry_offset(), 16);
    assert_eq!(table.entries()[1].blob(), b"world\0\0\0");

    // dwLength 12 is also not a multiple of 8: four bytes of padding follow, the next entry is at +16.
    let mut t = vec![0u8; 16];
    t[0..4].copy_from_slice(&12u32.to_le_bytes());
    t.extend(entry(
        WIN_CERT_REVISION_2_0,
        WIN_CERT_TYPE_PKCS_SIGNED_DATA,
        b"next",
    ));
    let buf = image(0, &t, 0);
    let table = CertificateTable::parse(&buf, 0, size_of(&t), &Limits::default())
        .unwrap()
        .unwrap();
    assert_eq!(table.len(), 2);
    assert_eq!(table.entries()[0].blob().len(), 4);
    assert_eq!(table.entries()[1].entry_offset(), 16);
}

#[test]
fn blob_is_the_bytes_after_the_eight_byte_header() {
    // 10 payload bytes: dwLength 18 pads to 24; the blob is the 16 bytes after the header, padding included.
    let payload: Vec<u8> = (1..=10).collect();
    let t = entry(
        WIN_CERT_REVISION_2_0,
        WIN_CERT_TYPE_PKCS_SIGNED_DATA,
        &payload,
    );
    assert_eq!(t.len(), 24);
    let buf = image(0, &t, 0);
    let table = CertificateTable::parse(&buf, 0, size_of(&t), &Limits::default())
        .unwrap()
        .unwrap();
    let e = &table.entries()[0];
    assert_eq!(e.blob().len(), 16);
    assert_eq!(&e.blob()[..10], &payload[..]);
    assert_eq!(&e.blob()[10..], &[0u8; 6]);
    // The blob borrows the image: it starts 8 bytes after the entry.
    assert_eq!(e.blob().as_ptr(), buf[8..].as_ptr());
}

#[test]
fn type_2_is_flagged_pkcs_signed_data() {
    let mut t = entry(
        WIN_CERT_REVISION_2_0,
        WIN_CERT_TYPE_PKCS_SIGNED_DATA,
        &[0; 8],
    );
    t.extend(entry(WIN_CERT_REVISION_2_0, WIN_CERT_TYPE_X509, &[0; 8]));
    let buf = image(0, &t, 0);
    let table = CertificateTable::parse(&buf, 0, size_of(&t), &Limits::default())
        .unwrap()
        .unwrap();
    assert_eq!(table.entries()[0].certificate_type(), 2);
    assert!(table.entries()[0].is_pkcs_signed_data());
    assert_eq!(table.entries()[1].certificate_type(), 1);
    assert!(!table.entries()[1].is_pkcs_signed_data());
}

#[test]
fn unknown_type_and_revision_are_kept_raw() {
    let t = entry(0xBEEF, 0x1234, &[9; 8]);
    let buf = image(0, &t, 0);
    let table = CertificateTable::parse(&buf, 0, size_of(&t), &Limits::default())
        .unwrap()
        .unwrap();
    let e = &table.entries()[0];
    assert_eq!(e.revision(), 0xBEEF);
    assert_eq!(e.certificate_type(), 0x1234);
    assert!(!e.is_pkcs_signed_data());
    assert_eq!(e.blob(), &[9u8; 8][..]);
}

fn table_at(buf: &[u8], offset: u32, size: u32) -> CertificateTable<'_> {
    CertificateTable::parse(buf, offset, size, &Limits::default())
        .unwrap()
        .unwrap()
}

#[test]
fn table_overlapping_the_headers_is_refused() {
    let t = entry(
        WIN_CERT_REVISION_2_0,
        WIN_CERT_TYPE_PKCS_SIGNED_DATA,
        &[0; 8],
    );
    let buf = image(0x100, &t, 0);
    // Header span [0, 0x108) reaches into the table at 0x100.
    let table = table_at(&buf, 0x100, size_of(&t));
    assert!(matches!(
        table.check_placement(&[0..0x108]),
        Err(Error::Invalid(_))
    ));
    // Header span that ends exactly at the table start is fine (half-open ranges).
    assert_eq!(table.check_placement(&[0..0x100]), Ok(()));
}

#[test]
fn table_inside_a_section_is_refused() {
    let t = entry(
        WIN_CERT_REVISION_2_0,
        WIN_CERT_TYPE_PKCS_SIGNED_DATA,
        &[0; 8],
    );
    let buf = image(0x100, &t, 0);
    let table = table_at(&buf, 0x100, size_of(&t));
    let headers = 0..0x40;
    // A section that wholly contains the table, one that covers only its tail, one that covers only its head.
    for sec in [0x80..0x200, 0x50..0x101, 0x10F..0x300] {
        assert!(
            matches!(
                table.check_placement(&[headers.clone(), sec.clone()]),
                Err(Error::Invalid(_))
            ),
            "section {sec:?}"
        );
    }
    // A section that ends where the table starts, and one that starts where it ends, are fine.
    assert_eq!(
        table.check_placement(&[headers, 0x40..0x100, 0x110..0x200]),
        Ok(())
    );
    // A zero-length range overlaps nothing, even inside the table.
    assert_eq!(table.check_placement(&[0x104..0x104]), Ok(()));
}

#[test]
fn table_before_trailing_data_is_accepted() {
    let t = entry(
        WIN_CERT_REVISION_2_0,
        WIN_CERT_TYPE_PKCS_SIGNED_DATA,
        &[0; 8],
    );
    let last = image(0x100, &t, 0);
    let not_last = image(0x100, &t, 0x30);
    let a = table_at(&last, 0x100, size_of(&t));
    let b = table_at(&not_last, 0x100, size_of(&t));
    let headers = [0..0x100];
    assert_eq!(a.check_placement(&headers), Ok(()));
    assert_eq!(b.check_placement(&headers), Ok(()));
    assert!(a.is_at_end_of(last.len()));
    assert!(!b.is_at_end_of(not_last.len()));
}
