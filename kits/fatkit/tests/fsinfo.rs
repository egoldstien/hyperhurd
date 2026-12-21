//! Tests of the `fat.fsinfo.*` rows of ROADMAP.md, which names them; layouts and rules are `docs/sources.md` S-facts.

mod common;
use common::{Fields, K, Sparse};
use fatkit::{Error, Geometry, bpb, fsinfo};

/// A FAT32 volume with an `FSInfo` sector at sector 1 holding the given hints.
fn src_with_fsinfo(g: &Geometry, free: u32, next: u32) -> Sparse {
    let mut s = Fields::with_clusters(K::F32, 70000, 1).source();
    let mut sec = vec![0u8; 512];
    sec[0..4].copy_from_slice(&0x4161_5252u32.to_le_bytes()); // S17 lead signature
    sec[484..488].copy_from_slice(&0x6141_7272u32.to_le_bytes()); // structure signature
    sec[488..492].copy_from_slice(&free.to_le_bytes());
    sec[492..496].copy_from_slice(&next.to_le_bytes());
    sec[508..512].copy_from_slice(&0xAA55_0000u32.to_le_bytes()); // trail signature
    s.patch(u64::from(g.fsinfo_sector) * 512, &sec);
    s
}

fn vol() -> (Geometry, Sparse) {
    let f = Fields::with_clusters(K::F32, 70000, 1);
    let g = bpb::parse(&f.source()).unwrap().geometry;
    let s = src_with_fsinfo(&g, 10, 20);
    (g, s)
}

#[test]
fn bad_signature_means_no_hints() {
    let (g, mut src) = vol();
    assert!(fsinfo::read(&src, &g).unwrap().is_some());
    // each of the three signatures (S17: offsets 0, 484, 508) is required
    for off in [0u64, 484, 508] {
        let mut s2 = src_with_fsinfo(&g, 10, 20);
        s2.patch(512 + off, &[0, 0, 0, 0]);
        assert_eq!(fsinfo::read(&s2, &g).unwrap(), None, "{off}");
    }
    // a volume with no FSInfo sector, and one that is not FAT32, have no hints
    let mut g0 = g;
    g0.fsinfo_sector = 0;
    assert_eq!(fsinfo::read(&src, &g0).unwrap(), None);
    src.len = 600; // sector 1 is cut off by the end of the source
    assert_eq!(fsinfo::read(&src, &g).unwrap(), None);
}

#[test]
fn hints_never_bound_a_read() {
    let (g, _) = vol();
    // S17: 0xFFFFFFFF means unknown
    let s1 = src_with_fsinfo(&g, u32::MAX, u32::MAX);
    let i = fsinfo::read(&s1, &g).unwrap().unwrap();
    assert_eq!((i.free_count, i.next_free), (None, None));
    assert!(!i.free_count_ignored && !i.next_free_ignored);
    // in range: kept, as hints
    let s2 = src_with_fsinfo(&g, 123, 77);
    let i = fsinfo::read(&s2, &g).unwrap().unwrap();
    assert_eq!((i.free_count, i.next_free), (Some(123), Some(77)));
    // out of range: dropped and reported, never an error and never used
    let s3 = src_with_fsinfo(&g, g.cluster_count + 1, g.cluster_count + 2);
    let i = fsinfo::read(&s3, &g).unwrap().unwrap();
    assert_eq!((i.free_count, i.next_free), (None, None));
    assert!(i.free_count_ignored && i.next_free_ignored);
    let s4 = src_with_fsinfo(&g, g.cluster_count, 1); // 1 is not a data cluster
    let i = fsinfo::read(&s4, &g).unwrap().unwrap();
    assert_eq!((i.free_count, i.next_free), (Some(g.cluster_count), None));
    assert!(i.next_free_ignored);
}

#[test]
fn sector_outside_reserved_area_refused() {
    let mut f = Fields::with_clusters(K::F32, 70000, 1);
    f.fsinfo = 31; // the last reserved sector: accepted
    assert_eq!(bpb::parse(&f.source()).unwrap().geometry.fsinfo_sector, 31);
    f.fsinfo = 32; // first sector after the reserved area: refused (S7)
    assert!(matches!(bpb::parse(&f.source()), Err(Error::Invalid(_))));
    f.fsinfo = 0xFFFF; // no FSInfo sector
    assert_eq!(bpb::parse(&f.source()).unwrap().geometry.fsinfo_sector, 0);
}

#[test]
fn only_fat32_has_hints() {
    // A FAT16 geometry never yields hints, whatever its FSInfo sector number says.
    let (g, src) = vol();
    let mut g16 = g;
    g16.kind = fatkit::Kind::Fat16;
    assert_eq!(fsinfo::read(&src, &g16).unwrap(), None);
}
