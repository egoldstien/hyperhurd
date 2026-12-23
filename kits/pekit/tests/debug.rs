//! Tests for the `coff.timestamp`, `sect.rva` and `debug.*` rows of `ROADMAP.md`. Images are
//! hand-built from `docs/sources.md` (P3, P15, P25, P26); none is from a real file.

use pekit::debug::{
    DEBUG_DIRECTORY_INDEX, DebugDirectory, IMAGE_DEBUG_TYPE_CODEVIEW, IMAGE_DEBUG_TYPE_REPRO,
};
use pekit::{Error, Image, Limits};

const TIMESTAMP: u32 = 0x5F3A_1234;

/// One PE32+ image: 16 directories, one section `.rdata` (VA 0x1000, raw 0x200 at file 0x200,
/// `VirtualSize` `vsize`), the debug directory entry pointing at `dir_rva`/`dir_size`, and `payload`
/// placed at the start of the section's raw data.
fn image(dir_rva: u32, dir_size: u32, vsize: u32, payload: &[u8], file_len: usize) -> Vec<u8> {
    let lfanew = 0x40usize;
    let opt_at = lfanew + 24;
    let opt_size = 112 + 8 * 16;
    let sect_at = opt_at + opt_size;
    let mut v = vec![0u8; file_len.max(0x400)];
    v[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
    v[lfanew..lfanew + 4].copy_from_slice(b"PE\0\0");
    v[lfanew + 6..lfanew + 8].copy_from_slice(&1u16.to_le_bytes()); // NumberOfSections
    v[lfanew + 8..lfanew + 12].copy_from_slice(&TIMESTAMP.to_le_bytes());
    v[lfanew + 20..lfanew + 22].copy_from_slice(&u16::try_from(opt_size).unwrap().to_le_bytes());
    v[opt_at..opt_at + 2].copy_from_slice(&0x20bu16.to_le_bytes());
    v[opt_at + 32..opt_at + 36].copy_from_slice(&0x1000u32.to_le_bytes()); // SectionAlignment
    v[opt_at + 36..opt_at + 40].copy_from_slice(&0x200u32.to_le_bytes()); // FileAlignment
    v[opt_at + 56..opt_at + 60].copy_from_slice(&0x2000u32.to_le_bytes()); // SizeOfImage
    v[opt_at + 60..opt_at + 64].copy_from_slice(&0x200u32.to_le_bytes()); // SizeOfHeaders
    v[opt_at + 108..opt_at + 112].copy_from_slice(&16u32.to_le_bytes());
    let d = opt_at + 112 + 8 * DEBUG_DIRECTORY_INDEX;
    v[d..d + 4].copy_from_slice(&dir_rva.to_le_bytes());
    v[d + 4..d + 8].copy_from_slice(&dir_size.to_le_bytes());
    v[sect_at..sect_at + 6].copy_from_slice(b".rdata");
    v[sect_at + 8..sect_at + 12].copy_from_slice(&vsize.to_le_bytes());
    v[sect_at + 12..sect_at + 16].copy_from_slice(&0x1000u32.to_le_bytes());
    v[sect_at + 16..sect_at + 20].copy_from_slice(&0x200u32.to_le_bytes());
    v[sect_at + 20..sect_at + 24].copy_from_slice(&0x200u32.to_le_bytes());
    v[0x200..0x200 + payload.len()].copy_from_slice(payload);
    v
}

/// A P25 entry: stamp, versions, type, size, rva, file pointer.
fn entry(kind: u32, size: u32, rva: u32, ptr: u32) -> Vec<u8> {
    let mut e = Vec::new();
    e.extend_from_slice(&0u32.to_le_bytes());
    e.extend_from_slice(&0xAABB_CCDDu32.to_le_bytes());
    e.extend_from_slice(&3u16.to_le_bytes());
    e.extend_from_slice(&4u16.to_le_bytes());
    e.extend_from_slice(&kind.to_le_bytes());
    e.extend_from_slice(&size.to_le_bytes());
    e.extend_from_slice(&rva.to_le_bytes());
    e.extend_from_slice(&ptr.to_le_bytes());
    e
}

#[test]
fn coff_time_date_stamp_is_read_from_offset_4() {
    let buf = image(0, 0, 0x200, &[], 0x400);
    let img = Image::parse(&buf, &Limits::default()).unwrap();
    assert_eq!(img.headers().time_date_stamp(), TIMESTAMP);
}

#[test]
fn rva_maps_through_the_section_and_refuses_outside_it() {
    let buf = image(0, 0, 0x200, &[], 0x400);
    let img = Image::parse(&buf, &Limits::default()).unwrap();
    assert_eq!(img.rva_to_file_offset(0x1000, 4), Some(0x200));
    assert_eq!(img.rva_to_file_offset(0x1010, 0x10), Some(0x210));
    assert_eq!(img.rva_to_file_offset(0x11fc, 4), Some(0x3fc));
    // In the header gap, past the section, and crossing its end.
    assert_eq!(img.rva_to_file_offset(0x0fff, 1), None);
    assert_eq!(img.rva_to_file_offset(0x1200, 1), None);
    assert_eq!(img.rva_to_file_offset(0x11fd, 4), None);
    assert_eq!(img.rva_to_file_offset(u32::MAX, u32::MAX), None);
}

#[test]
fn rva_range_leaving_the_file_is_none() {
    // The section claims 0x200 raw bytes at 0x200 but the file ends at 0x300.
    let mut buf = image(0, 0, 0x200, &[], 0x400);
    buf.truncate(0x300);
    let sections =
        pekit::section::SectionTable::parse(&buf, 0x40 + 24 + 240, 1, &Limits::default()).unwrap();
    assert_eq!(
        sections.rva_to_file_offset(0x1000, 0x100, buf.len()),
        Some(0x200)
    );
    assert_eq!(sections.rva_to_file_offset(0x1000, 0x101, buf.len()), None);
}

#[test]
fn rva_stops_at_virtual_size_when_smaller_than_raw_data() {
    let buf = image(0, 0, 0x80, &[], 0x400);
    let img = Image::parse(&buf, &Limits::default()).unwrap();
    assert_eq!(img.rva_to_file_offset(0x1000, 0x80), Some(0x200));
    assert_eq!(img.rva_to_file_offset(0x1000, 0x81), None);
}

#[test]
fn debug_entries_are_read_field_by_field() {
    let mut p = entry(IMAGE_DEBUG_TYPE_CODEVIEW, 4, 0x1038, 0x238);
    p.extend(entry(IMAGE_DEBUG_TYPE_REPRO, 0, 0, 0));
    p.extend_from_slice(b"RAW!");
    let buf = image(0x1000, 56, 0x200, &p, 0x400);
    let img = Image::parse(&buf, &Limits::default()).unwrap();
    let dir = img.debug_directory().unwrap().unwrap();
    assert_eq!(dir.len(), 2);
    let e0 = dir.get(0).unwrap();
    assert_eq!(e0.characteristics, 0);
    assert_eq!(e0.time_date_stamp, 0xAABB_CCDD);
    assert_eq!((e0.major_version, e0.minor_version), (3, 4));
    assert_eq!(e0.kind, IMAGE_DEBUG_TYPE_CODEVIEW);
    assert_eq!(e0.kind_name(), Some("CODEVIEW"));
    assert_eq!(
        (
            e0.size_of_data,
            e0.address_of_raw_data,
            e0.pointer_to_raw_data
        ),
        (4, 0x1038, 0x238)
    );
    assert_eq!(e0.data(&buf), Some(&b"RAW!"[..]));
    let kinds: Vec<u32> = dir.iter().map(|e| e.kind).collect();
    assert_eq!(kinds, [2, 16]);
    assert_eq!(dir.get(1).unwrap().kind_name(), Some("REPRO"));
    assert!(dir.get(2).is_none());
}

#[test]
fn unknown_type_has_no_name_and_partial_entry_is_ignored() {
    let p = entry(0x77, 0, 0, 0);
    let buf = image(0x1000, 28 + 10, 0x200, &p, 0x400);
    let img = Image::parse(&buf, &Limits::default()).unwrap();
    let dir = img.debug_directory().unwrap().unwrap();
    assert_eq!(dir.len(), 1);
    assert_eq!(dir.get(0).unwrap().kind_name(), None);
}

#[test]
fn entry_data_leaving_the_file_is_none() {
    let p = entry(IMAGE_DEBUG_TYPE_CODEVIEW, 0x1000, 0, 0x200);
    let buf = image(0x1000, 28, 0x200, &p, 0x400);
    let img = Image::parse(&buf, &Limits::default()).unwrap();
    let e = img.debug_directory().unwrap().unwrap().get(0).unwrap();
    assert_eq!(e.data(&buf), None);
}

#[test]
fn absent_or_empty_directory_is_none() {
    let buf = image(0x1000, 0, 0x200, &[], 0x400);
    let img = Image::parse(&buf, &Limits::default()).unwrap();
    assert!(img.debug_directory().unwrap().is_none());
}

#[test]
fn unmappable_or_sub_entry_directory_is_none_not_an_error() {
    // RVA in no section.
    let buf = image(0x5000, 28, 0x200, &[], 0x400);
    let img = Image::parse(&buf, &Limits::default()).unwrap();
    assert!(img.debug_directory().unwrap().is_none());
    // Range crossing the end of the section's file-backed bytes.
    let buf = image(0x11f0, 56, 0x200, &[], 0x400);
    let img = Image::parse(&buf, &Limits::default()).unwrap();
    assert!(img.debug_directory().unwrap().is_none());
    // Fewer than 28 bytes: no whole entry.
    let buf = image(0x1000, 27, 0x200, &[], 0x400);
    let img = Image::parse(&buf, &Limits::default()).unwrap();
    assert!(img.debug_directory().unwrap().is_none());
}

#[test]
fn entry_count_cap_is_checked_before_the_table_is_read() {
    let buf = image(0x1000, 28 * 5, 0x200, &[], 0x400);
    let lim = Limits {
        max_debug_entries: 4,
        ..Limits::default()
    };
    let img = Image::parse(&buf, &lim).unwrap();
    assert!(matches!(img.debug_directory(), Err(Error::Limit(_))));
    // A hostile size is a Limit error, not an allocation or a long loop.
    let buf = image(0x1000, u32::MAX, 0x200, &[], 0x400);
    let img = Image::parse(&buf, &Limits::default()).unwrap();
    assert!(matches!(img.debug_directory(), Err(Error::Limit(_))));
    // The standalone parser applies the same cap and the same bounds.
    assert!(matches!(
        DebugDirectory::parse(&buf, 0, 28 * 65, 64),
        Err(Error::Limit(_))
    ));
    assert!(matches!(
        DebugDirectory::parse(&buf, 0x3f0, 28, 64),
        Err(Error::Truncated)
    ));
}
