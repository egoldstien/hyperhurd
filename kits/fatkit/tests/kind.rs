//! Tests of the `fat.kind.*` rows of ROADMAP.md, which names them; layouts and rules are `docs/sources.md` S-facts.

mod common;
use common::{Fields, K};
use fatkit::{Error, Kind, bpb};

#[test]
fn boundary_cluster_counts_pick_each_kind() {
    // S11: < 4085 is FAT12, < 65525 is FAT16, otherwise FAT32. Volumes are built per the
    // BPB shape of their kind (FAT32 has a 32-bit FAT size and no root directory).
    let cases = [
        (K::F12, 1, Kind::Fat12),
        (K::F12, 4084, Kind::Fat12),
        (K::F16, 4085, Kind::Fat16),
        (K::F16, 65524, Kind::Fat16),
        (K::F32, 65525, Kind::Fat32),
        (K::F32, 1_000_000, Kind::Fat32),
    ];
    for (k, count, want) in cases {
        let f = Fields::with_clusters(k, count, 1);
        let g = bpb::parse(&f.source()).unwrap().geometry;
        assert_eq!(g.kind, want, "{count}");
        assert_eq!(g.cluster_count, count);
    }
}

#[test]
fn type_string_lying_does_not_change_kind() {
    for (label, k, count, want) in [
        (*b"FAT12   ", K::F16, 5000, Kind::Fat16),
        (*b"FAT16   ", K::F12, 4084, Kind::Fat12),
        (*b"FAT32   ", K::F12, 100, Kind::Fat12),
    ] {
        let mut f = Fields::with_clusters(k, count, 1);
        f.fs_type = label;
        assert_eq!(bpb::parse(&f.source()).unwrap().geometry.kind, want);
    }
    // a FAT16-shaped BPB whose cluster count says FAT32 contradicts itself (S4) and is refused
    let mut f = Fields::with_clusters(K::F16, 65524, 1);
    f.tot32 = 70000 * 2; // more clusters than FAT16 can have
    f.tot16 = 0;
    f.fatsz16 = 600;
    assert!(matches!(bpb::parse(&f.source()), Err(Error::Invalid(_))));
}

#[test]
fn overflowing_geometry_refused() {
    let mut f = Fields::with_clusters(K::F32, 70000, 1);
    f.fatsz32 = u32::MAX;
    assert!(matches!(bpb::parse(&f.source()), Err(Error::Invalid(_))));
    let mut f = Fields::with_clusters(K::F16, 5000, 1);
    f.rsvd = u16::MAX;
    f.nfats = u8::MAX;
    f.fatsz16 = u16::MAX;
    f.root_ent = u16::MAX;
    assert!(matches!(bpb::parse(&f.source()), Err(Error::Invalid(_))));
    // a total-sector count of u32::MAX with 128 sectors per cluster is a valid count; the
    // source is far too short, so the volume is refused rather than allocated
    let mut f = Fields::with_clusters(K::F32, 70000, 128);
    f.tot32 = u32::MAX;
    f.fatsz32 = 1;
    assert!(bpb::parse(&f.source()).is_err());
}

#[test]
fn media_byte_and_a_longer_source_change_nothing() {
    for (k, count) in [(K::F12, 4084), (K::F16, 4085), (K::F16, 65524)] {
        for media in [0xF0, 0xF8, 0xFF] {
            let mut f = Fields::with_clusters(k, count, 1);
            f.media = media;
            let want = bpb::parse(&Fields::with_clusters(k, count, 1).source())
                .unwrap()
                .geometry;
            let mut src = f.source();
            src.len *= 100;
            assert_eq!(bpb::parse(&src).unwrap().geometry, want, "{count} {media}");
        }
    }
}

#[test]
fn a_count_that_would_make_the_bad_mark_allocatable_is_refused() {
    // S14: the highest cluster is count + 1, and 0x0FFFFFF7 (the bad mark) must not be one. The
    // crate stops one short of that: the last count accepted is 0x0FFFFFF5.
    for (count, ok) in [(0x0FFF_FFF5, true), (0x0FFF_FFF6, false)] {
        let f = Fields::with_clusters(K::F32, count, 1);
        let got = bpb::parse(&f.source());
        if ok {
            assert_eq!(got.unwrap().geometry.max_cluster(), 0x0FFF_FFF6);
        } else {
            assert_eq!(got, Err(Error::Invalid("cluster count")));
        }
    }
}

#[test]
fn root_directory_sectors_round_up_before_the_count() {
    // S10: 500 root entries are 31.25 sectors, counted as 32. Counted as 31 this volume would have
    // 4085 clusters and be FAT16.
    let mut f = Fields::with_clusters(K::F12, 4084, 1);
    f.root_ent = 500;
    let g = bpb::parse(&f.source()).unwrap().geometry;
    assert_eq!((g.kind, g.cluster_count), (Kind::Fat12, 4084));
}

#[test]
fn a_shape_that_contradicts_the_kind_is_refused_field_by_field() {
    // S4: a FAT12 or FAT16 count needs a root directory and the 16-bit FAT size.
    for (k, count) in [(K::F12, 100), (K::F16, 5000)] {
        let mut f = Fields::with_clusters(k, count, 1);
        let root_sectors = 32;
        f.root_ent = 0;
        f.tot16 -= root_sectors;
        assert_eq!(
            bpb::parse(&f.source()),
            Err(Error::Invalid("root entry count"))
        );
    }
    // A data region that would be negative is an error, not a wrap (S11).
    let mut f = Fields::with_clusters(K::F16, 5000, 4);
    f.tot16 = 40;
    assert_eq!(
        bpb::parse(&f.source()),
        Err(Error::Invalid("regions exceed total sectors"))
    );
}
