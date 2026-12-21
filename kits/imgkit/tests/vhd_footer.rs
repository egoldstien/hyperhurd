//! Tests for the VHD footer against the Hyper-V-accepted Hurd footer.

use imgkit::vhd::{DISK_TYPE_FIXED, FOOTER_SIZE, Footer, Geometry, NO_DATA_OFFSET, VhdError};

const FIXTURE: &[u8] = include_bytes!("fixtures/hurd-4000mib-footer.bin");
const HURD_SIZE: u64 = 4_194_304_000;
const HURD_TIMESTAMP: u32 = 0x32b5_58f9;
const HURD_ID: [u8; 16] = [
    0x81, 0x12, 0x6f, 0x69, 0x7f, 0xe4, 0x5f, 0x40, 0x9a, 0x24, 0x47, 0xec, 0xde, 0x91, 0xe8, 0xc6,
];

fn geo(c: u16, h: u8, s: u8) -> Geometry {
    Geometry {
        cylinders: c,
        heads: h,
        sectors_per_track: s,
    }
}

#[test]
fn fixture_is_one_footer() {
    assert_eq!(FIXTURE.len(), FOOTER_SIZE);
}

#[test]
fn parses_every_field_of_the_hurd_footer() {
    let f = Footer::parse(FIXTURE).unwrap();
    assert_eq!(f.features, 2);
    assert_eq!(f.format_version, 0x0001_0000);
    assert_eq!(f.data_offset, 0xFFFF_FFFF_FFFF_FFFF);
    assert_eq!(f.data_offset, NO_DATA_OFFSET);
    assert_eq!(f.timestamp, HURD_TIMESTAMP);
    assert_eq!(&f.creator_app, b"hurd");
    assert_eq!(f.creator_version, 0x0001_0000);
    assert_eq!(&f.creator_host_os, b"Wi2k");
    assert_eq!(f.original_size, HURD_SIZE);
    assert_eq!(f.current_size, HURD_SIZE);
    assert_eq!(f.geometry, geo(8126, 16, 63));
    assert_eq!(f.disk_type, DISK_TYPE_FIXED);
    assert_eq!(f.unique_id, HURD_ID);
    assert_eq!(f.saved_state, 0);
}

#[test]
fn checksum_in_fixture_is_ones_complement_of_sum() {
    let mut b = FIXTURE.to_vec();
    let stored = u32::from_be_bytes(b[64..68].try_into().unwrap());
    b[64..68].fill(0);
    let sum: u32 = b.iter().map(|&x| u32::from(x)).sum();
    assert_eq!(stored, !sum);
    assert_eq!(stored, 0xFFFF_E3C1);
}

#[test]
fn re_encoding_the_fixture_fields_is_byte_identical() {
    let f = Footer::parse(FIXTURE).unwrap();
    assert_eq!(f.to_bytes().as_slice(), FIXTURE);
}

#[test]
fn fixed_builds_the_fixture_from_injected_inputs() {
    let f = Footer::fixed(HURD_SIZE, HURD_TIMESTAMP, HURD_ID).unwrap();
    assert_eq!(f.to_bytes().as_slice(), FIXTURE);
}

#[test]
fn round_trips() {
    for size in [512, 1 << 20, 504 << 20, HURD_SIZE, 1 << 40] {
        let f = Footer::fixed(size, 12345, [7; 16]).unwrap();
        let bytes = f.to_bytes();
        assert_eq!(Footer::parse(&bytes).unwrap(), f);
        assert_eq!(Footer::parse(&bytes).unwrap().to_bytes(), bytes);
    }
}

#[test]
fn saved_state_survives_a_round_trip() {
    let mut f = Footer::fixed(1 << 20, 1, [1; 16]).unwrap();
    f.saved_state = 1;
    assert_eq!(Footer::parse(&f.to_bytes()).unwrap().saved_state, 1);
}

#[test]
fn corrupted_checksum_is_rejected() {
    let mut b = FIXTURE.to_vec();
    b[67] ^= 1;
    assert!(matches!(
        Footer::parse(&b),
        Err(VhdError::BadChecksum { .. })
    ));
}

#[test]
fn corrupted_body_is_rejected_by_checksum() {
    let mut b = FIXTURE.to_vec();
    b[100] = 1;
    assert!(matches!(
        Footer::parse(&b),
        Err(VhdError::BadChecksum { .. })
    ));
}

#[test]
fn corrupted_cookie_is_rejected() {
    let mut b = FIXTURE.to_vec();
    b[0] = b'C';
    assert_eq!(Footer::parse(&b), Err(VhdError::BadCookie));
}

#[test]
fn wrong_length_is_rejected() {
    assert_eq!(
        Footer::parse(&FIXTURE[..511]),
        Err(VhdError::BadLength(511))
    );
    let mut long = FIXTURE.to_vec();
    long.push(0);
    assert_eq!(Footer::parse(&long), Err(VhdError::BadLength(513)));
}

#[test]
fn non_sector_multiple_sizes_are_rejected() {
    assert_eq!(
        Footer::fixed(HURD_SIZE + 1, 0, [0; 16]),
        Err(VhdError::BadSize(HURD_SIZE + 1))
    );
    assert_eq!(Footer::fixed(0, 0, [0; 16]), Err(VhdError::BadSize(0)));

    // A well-formed footer (valid checksum) whose size is not a multiple of 512 is rejected by parse.
    let mut f = Footer::parse(FIXTURE).unwrap();
    f.current_size += 1;
    assert_eq!(
        Footer::parse(&f.to_bytes()),
        Err(VhdError::BadSize(HURD_SIZE + 1))
    );
}

#[test]
fn geometry_for_known_sizes() {
    let g = |bytes: u64| Geometry::for_sectors(bytes / 512);
    // The Hurd image, accepted by Hyper-V.
    assert_eq!(g(HURD_SIZE), geo(8126, 16, 63));
    // 1 MiB: smallest-geometry branch (17 sectors, 4 heads).
    assert_eq!(g(1 << 20), geo(30, 4, 17));
    // 200 MiB: the 31 sectors-per-track branch (409600 / 31 / 16 = 825).
    assert_eq!(g(200 << 20), geo(825, 16, 31));
    // 504 MiB is exactly 1024 * 16 * 63 sectors.
    assert_eq!(g(504 << 20), geo(1024, 16, 63));
    // 32 GiB is above 65535*16*63 sectors: 255 sectors per track.
    assert_eq!(g(32 << 30), geo(16448, 16, 255));
    // 1 TiB clamps to 65535 cylinders.
    assert_eq!(g(1 << 40), geo(65535, 16, 255));
}

#[test]
fn error_messages_mention_the_problem() {
    let e = Footer::parse(&[0; 3]).unwrap_err();
    assert!(e.to_string().contains("512"));
    assert!(VhdError::BadCookie.to_string().contains("conectix"));
}
