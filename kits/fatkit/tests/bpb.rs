//! Tests of the `fat.bpb.*` rows of ROADMAP.md, which names them; layouts and rules are `docs/sources.md` S-facts.

mod common;
use common::{Fields, K};
use fatkit::{Error, Kind, bpb};

#[test]
fn common_fields_are_read_from_their_offsets() {
    let f = Fields::with_clusters(K::F16, 5000, 4);
    let p = bpb::parse(&f.source()).unwrap();
    let g = p.geometry;
    // S2/S10 by hand: reserved 1, 2 FATs of 20 sectors (5002 entries * 2 bytes / 512, rounded up), root 512*32/512 = 32.
    assert_eq!(g.kind, Kind::Fat16);
    assert_eq!(g.bytes_per_sector, 512);
    assert_eq!(g.sectors_per_cluster, 4);
    assert_eq!(g.fat_offset, 512);
    assert_eq!(g.fat_bytes, 20 * 512);
    assert_eq!(g.root_dir_offset, 512 + 2 * 20 * 512);
    assert_eq!(g.root_dir_bytes, 512 * 32);
    assert_eq!(g.data_offset, (1 + 40 + 32) * 512);
    assert_eq!(g.cluster_count, 5000);
    assert_eq!(p.media, 0xF8);
    assert_eq!(p.volume_id, Some(0xDEAD_BEEF));
    assert_eq!(&p.fs_type, b"FAT     ");
}

#[test]
fn common_zero_bytes_per_sector_refused() {
    for bad in [0u16, 256, 513, 8192] {
        let mut f = Fields::with_clusters(K::F16, 5000, 4);
        f.bps = bad;
        assert!(
            matches!(
                bpb::parse(&common::Sparse::new(1 << 24, f.sector())),
                Err(Error::Invalid(_))
            ),
            "{bad}"
        );
    }
}

#[test]
fn common_non_power_of_two_sectors_per_cluster_refused() {
    for bad in [0u8, 3, 6, 129, 255] {
        let mut f = Fields::with_clusters(K::F16, 5000, 4);
        f.spc = bad;
        assert!(
            matches!(bpb::parse(&f.source()), Err(Error::Invalid(_))),
            "{bad}"
        );
    }
    for good in [1u8, 2, 4, 8, 16, 32, 64, 128] {
        let f = Fields::with_clusters(K::F16, 5000, good);
        assert!(bpb::parse(&f.source()).is_ok(), "{good}");
    }
}

#[test]
fn common_zero_fat_count_refused() {
    let mut f = Fields::with_clusters(K::F16, 5000, 4);
    f.nfats = 0;
    assert!(matches!(bpb::parse(&f.source()), Err(Error::Invalid(_))));
    let mut f = Fields::with_clusters(K::F16, 5000, 4);
    f.rsvd = 0;
    assert!(matches!(bpb::parse(&f.source()), Err(Error::Invalid(_))));
    let mut f = Fields::with_clusters(K::F16, 5000, 4);
    f.media = 0x80;
    assert!(matches!(bpb::parse(&f.source()), Err(Error::Invalid(_))));
}

#[test]
fn common_bad_signature_refused() {
    let mut f = Fields::with_clusters(K::F16, 5000, 4);
    f.sig = [0xAA, 0x55];
    assert!(matches!(bpb::parse(&f.source()), Err(Error::Invalid(_))));
    f.sig = [0x55, 0x00]; // each byte is checked on its own (S8)
    assert!(matches!(bpb::parse(&f.source()), Err(Error::Invalid(_))));
    f.sig = [0x00, 0xAA];
    assert!(matches!(bpb::parse(&f.source()), Err(Error::Invalid(_))));
    // S8: the signature is at 510 and 511 even when the sector is larger than 512 bytes.
    let mut f = Fields::with_clusters(K::F16, 5000, 4);
    f.bps = 4096;
    let mut head = f.sector();
    head.resize(4096, 0);
    let src = common::Sparse::new(f.total_sectors() * 4096, head);
    // the signature sits at 510 and 511 of a 4096-byte sector too: the volume opens
    assert!(bpb::parse(&src).is_ok());
    let short = common::Sparse::new(100, vec![0; 100]);
    assert_eq!(bpb::parse(&short).unwrap_err(), Error::Truncated);
}

#[test]
fn fat32_fields_are_read_from_their_offsets() {
    let mut f = Fields::with_clusters(K::F32, 70000, 1);
    f.root_clus = 5;
    f.fsinfo = 3;
    f.bkboot = 7;
    let p = bpb::parse(&f.source()).unwrap();
    let g = p.geometry;
    assert_eq!(g.kind, Kind::Fat32);
    assert_eq!(g.root_cluster, 5);
    assert_eq!(g.fsinfo_sector, 3);
    assert_eq!(p.backup_boot_sector, Some(7));
    assert_eq!(g.root_dir_bytes, 0);
    assert_eq!(g.root_dir_offset, g.data_offset);
    assert_eq!(g.cluster_count, 70000);
    assert_eq!(&p.fs_type, b"FAT32   ");
    assert_eq!(p.active_fat, None);
    // S7: bit 7 set means one FAT is active, number in bits 0 to 3.
    f.ext_flags = 0x0081;
    assert_eq!(bpb::parse(&f.source()).unwrap().active_fat, Some(1));
    f.ext_flags = 0x0083; // FAT 3 of 2: out of range
    assert!(matches!(bpb::parse(&f.source()), Err(Error::Invalid(_))));
    f.ext_flags = 0x0003; // mirroring on: the number is not valid, ignored
    assert_eq!(bpb::parse(&f.source()).unwrap().active_fat, None);
}

#[test]
fn fat32_nonzero_version_handled() {
    let mut f = Fields::with_clusters(K::F32, 70000, 1);
    f.fsver = 0x0100;
    assert!(matches!(
        bpb::parse(&f.source()),
        Err(Error::Unsupported(_))
    ));
    let mut f = Fields::with_clusters(K::F32, 70000, 1);
    f.root_clus = 1;
    assert!(matches!(bpb::parse(&f.source()), Err(Error::Invalid(_))));
    f.root_clus = 70002; // count + 1 is the last data cluster
    assert!(matches!(bpb::parse(&f.source()), Err(Error::Invalid(_))));
    f.root_clus = 70001;
    assert!(bpb::parse(&f.source()).is_ok());
    let mut f = Fields::with_clusters(K::F32, 70000, 1);
    f.root_ent = 512;
    assert!(matches!(bpb::parse(&f.source()), Err(Error::Invalid(_))));
    let mut f = Fields::with_clusters(K::F32, 70000, 1);
    f.fsinfo = 32; // not inside the 32 reserved sectors
    assert!(matches!(bpb::parse(&f.source()), Err(Error::Invalid(_))));
}

#[test]
fn fat32_type_string_does_not_decide() {
    let mut f = Fields::with_clusters(K::F16, 5000, 4);
    f.fs_type = *b"FAT32   ";
    assert_eq!(bpb::parse(&f.source()).unwrap().geometry.kind, Kind::Fat16);
    let mut f = Fields::with_clusters(K::F16, 3000, 4);
    f.fs_type = *b"FAT16   ";
    assert_eq!(bpb::parse(&f.source()).unwrap().geometry.kind, Kind::Fat12);
}

#[test]
fn validate_fat_region_past_end_refused() {
    let mut f = Fields::with_clusters(K::F16, 5000, 4);
    f.tot16 = 40; // FATs and root alone take 73 sectors
    assert!(matches!(bpb::parse(&f.source()), Err(Error::Invalid(_))));
}

#[test]
fn validate_total_sectors_past_source_refused() {
    let f = Fields::with_clusters(K::F16, 5000, 4);
    let mut src = f.source();
    src.len -= 512; // S9: the volume claims one sector more than the source holds
    assert!(matches!(bpb::parse(&src), Err(Error::Invalid(_))));
    src.len += 512 * 10; // a source larger than the volume is fine (S9)
    assert!(bpb::parse(&src).is_ok());
}

#[test]
fn validate_fat_too_small_for_cluster_count_refused() {
    let mut f = Fields::with_clusters(K::F16, 5000, 4);
    f.fatsz16 = 19; // 5002 entries need 20 sectors of 512 bytes (S16); keep the total as it was
    assert!(matches!(bpb::parse(&f.source()), Err(Error::Invalid(_))));
    // a FAT that is longer than it needs to be is accepted (S16); the total grows with it
    let mut f = Fields::with_clusters(K::F16, 5000, 4);
    f.fatsz16 += 3;
    f.tot16 += 6;
    assert!(bpb::parse(&f.source()).is_ok());
}

#[test]
fn sixteen_bit_total_wins_over_the_32_bit_field() {
    // S11: TotSec is BPB_TotSec16 when that is non-zero, whatever BPB_TotSec32 holds.
    let mut f = Fields::with_clusters(K::F16, 5000, 4);
    assert_ne!(f.tot16, 0, "this volume must use the 16-bit field");
    f.tot32 = 0xFFFF_0000;
    let p = bpb::parse(&f.source()).unwrap();
    assert_eq!(p.geometry.cluster_count, 5000);
}

#[test]
fn fat16_shape_with_a_32_bit_fat_size_is_refused() {
    // A volume whose cluster count says FAT16 must use the 16-bit FAT size (S4).
    let f = Fields::with_clusters(K::F16, 5000, 4);
    let sectors = u32::from(f.fatsz16);
    let mut g = f.clone();
    g.fatsz16 = 0;
    let mut src = g.source();
    src.patch(36, &sectors.to_le_bytes());
    assert!(matches!(bpb::parse(&src), Err(Error::Invalid(_))));
}

#[test]
fn common_only_the_four_sector_sizes_are_accepted() {
    // S3: the volume is consistent apart from the sector size, so nothing else can be what refuses it.
    for bps in [
        0u16, 128, 256, 512, 768, 1024, 1536, 2048, 4096, 8192, 32768,
    ] {
        let mut f = Fields::with_clusters(K::F16, 5000, 4);
        f.bps = bps;
        let len = f.total_sectors() * u64::from(bps.max(512));
        let got = bpb::parse(&common::Sparse::new(len, f.sector()));
        if matches!(bps, 512 | 1024 | 2048 | 4096) {
            assert_eq!(got.unwrap().geometry.bytes_per_sector, u32::from(bps));
        } else {
            assert_eq!(got, Err(Error::Invalid("bytes per sector")), "{bps}");
        }
    }
}

#[test]
fn common_only_f0_and_f8_to_ff_media_bytes_are_accepted() {
    for media in 0..=u8::MAX {
        let mut f = Fields::with_clusters(K::F16, 5000, 4);
        f.media = media;
        let got = bpb::parse(&f.source());
        if media == 0xF0 || media >= 0xF8 {
            assert_eq!(got.unwrap().media, media);
        } else {
            assert_eq!(got, Err(Error::Invalid("media byte")), "{media:#04x}");
        }
    }
}

#[test]
fn fat32_each_size_field_is_checked() {
    let base = || Fields::with_clusters(K::F32, 70000, 1);
    let refused = |f: &Fields, what: &'static str| {
        assert_eq!(
            bpb::parse(&f.source()),
            Err(Error::Invalid(what)),
            "{what}: {f:?}"
        );
    };
    // BPB_FATSz16 must be 0, even when it holds the right number.
    let mut f = base();
    f.fatsz16 = u16::try_from(f.fatsz32).unwrap();
    refused(&f, "FAT32 size fields");
    // BPB_TotSec16 must be 0. A count of 65,525 clusters cannot fit in 16 bits, so only the message
    // tells this check from the later ones.
    let mut f = base();
    (f.rsvd, f.nfats, f.fatsz32, f.tot16) = (2, 1, 1, u16::MAX);
    (f.fsinfo, f.bkboot) = (0, 0);
    let mut src = f.source();
    src.len = 1 << 30;
    assert_eq!(bpb::parse(&src), Err(Error::Invalid("FAT32 size fields")));
    // BPB_FATSz32 and BPB_TotSec32 must be non-zero.
    let mut f = base();
    f.fatsz32 = 0;
    let mut src = f.source();
    src.len = 1 << 30;
    assert_eq!(bpb::parse(&src), Err(Error::Invalid("FAT size")));
    let mut f = base();
    f.tot32 = 0;
    let mut src = f.source();
    src.len = 1 << 30;
    assert_eq!(bpb::parse(&src), Err(Error::Invalid("total sectors")));
    // S7: the minor version counts as much as the major one.
    for version in [0x0001, 0x0100, 0xFFFF] {
        let mut f = base();
        f.fsver = version;
        assert_eq!(
            bpb::parse(&f.source()),
            Err(Error::Unsupported("FAT32 version")),
            "{version:#06x}"
        );
    }
}

#[test]
fn fat32_active_fat_uses_four_bits_and_must_exist() {
    let mut f = Fields::with_clusters(K::F32, 70000, 1);
    f.nfats = 16;
    f.tot32 += 14 * f.fatsz32;
    f.ext_flags = 0x0089; // bit 7, and FAT 9 in bits 0 to 3
    assert_eq!(bpb::parse(&f.source()).unwrap().active_fat, Some(9));
    f.ext_flags = 0xFF70; // only reserved bits: mirroring stays on (S7)
    assert_eq!(bpb::parse(&f.source()).unwrap().active_fat, None);
    let mut f = Fields::with_clusters(K::F32, 70000, 1);
    f.ext_flags = 0x0082; // two FATs: number 2 is the first that does not exist
    assert_eq!(
        bpb::parse(&f.source()),
        Err(Error::Invalid("active FAT number"))
    );
}

#[test]
fn fat32_reserved_area_sectors_are_range_checked() {
    let base = || Fields::with_clusters(K::F32, 70000, 1); // 32 reserved sectors
    for (bkboot, want) in [(31, Some(31)), (0, None), (0xFFFF, None)] {
        let mut f = base();
        f.bkboot = bkboot;
        assert_eq!(
            bpb::parse(&f.source()).unwrap().backup_boot_sector,
            want,
            "{bkboot}"
        );
    }
    for bkboot in [32, 33, 0xFFFE] {
        let mut f = base();
        f.bkboot = bkboot;
        assert_eq!(
            bpb::parse(&f.source()),
            Err(Error::Invalid("backup boot sector")),
            "{bkboot}"
        );
    }
    for root_clus in [0, 1, 70002, u32::MAX] {
        let mut f = base();
        f.root_clus = root_clus;
        assert_eq!(
            bpb::parse(&f.source()),
            Err(Error::Invalid("root cluster")),
            "{root_clus}"
        );
    }
}

#[test]
fn validate_fat_must_hold_the_last_entry_of_each_kind() {
    // S16: entries 0 to count + 1. For each kind a FAT one sector short of that is refused, and a
    // FAT that just holds it is accepted.
    for (k, count) in [
        (K::F12, 4000),
        (K::F16, 5118), // 5120 entries are exactly 20 sectors
        (K::F16, 5119), // one more entry needs a 21st
        (K::F32, 70000),
    ] {
        let f = Fields::with_clusters(k, count, 1);
        assert_eq!(
            bpb::parse(&f.source()).unwrap().geometry.cluster_count,
            count
        );
        let mut short = f.clone();
        // Two FATs each lose a sector and so does the total, so the cluster count does not move.
        if k == K::F32 {
            short.fatsz32 -= 1;
            short.tot32 -= 2;
        } else {
            short.fatsz16 -= 1;
            short.tot16 -= 2;
        }
        assert_eq!(
            bpb::parse(&short.source()),
            Err(Error::Invalid("FAT too small for the cluster count")),
            "{k:?} {count}"
        );
    }
}

#[test]
fn fat32_display_fields_come_from_their_offsets() {
    let f = Fields::with_clusters(K::F32, 70000, 1);
    let p = bpb::parse(&f.source()).unwrap();
    assert_eq!(p.volume_id, Some(0xDEAD_BEEF));
    assert_eq!(&p.volume_label, b"NO NAME    ");
    assert_eq!(&p.fs_type, b"FAT32   ");
    // S5: a type string that lies changes nothing, on a FAT32 volume or on a smaller one that
    // carries "FAT32" where a FAT32 boot sector would.
    let mut src = f.source();
    src.patch(82, b"FAT16   ");
    assert_eq!(bpb::parse(&src).unwrap().geometry.kind, Kind::Fat32);
    let mut src = Fields::with_clusters(K::F16, 5000, 4).source();
    src.patch(82, b"FAT32   ");
    assert_eq!(bpb::parse(&src).unwrap().geometry.kind, Kind::Fat16);
}
