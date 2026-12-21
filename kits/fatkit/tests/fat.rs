//! Tests for the `fat.fat.*` rows of ROADMAP.md. Images are built by hand from `docs/sources.md` S12, S13, S15 and S16.

use fatkit::fat::{self, VolumeFlags};
use fatkit::{Error, Geometry, Kind};

const SECTOR: u64 = 512;
/// The FAT starts one sector into the image (a single reserved sector).
const FAT_AT: u64 = SECTOR;

/// A geometry with one reserved sector, one FAT of `fat_sectors` sectors and `cluster_count` clusters.
fn geom(kind: Kind, cluster_count: u32, fat_sectors: u64) -> Geometry {
    Geometry {
        kind,
        bytes_per_sector: 512,
        sectors_per_cluster: 1,
        fat_offset: FAT_AT,
        fat_bytes: fat_sectors * SECTOR,
        num_fats: 1,
        root_dir_offset: FAT_AT + fat_sectors * SECTOR,
        root_dir_bytes: 0,
        data_offset: FAT_AT + fat_sectors * SECTOR,
        cluster_count,
        root_cluster: 0,
        fsinfo_sector: 0,
    }
}

/// A zeroed image holding the reserved sector and the FAT of `g`.
fn image(g: &Geometry) -> Vec<u8> {
    vec![0; usize::try_from(g.fat_offset + g.fat_bytes).unwrap()]
}

fn at(g: &Geometry, off: u64) -> usize {
    usize::try_from(g.fat_offset + off).unwrap()
}

fn set12(img: &mut [u8], g: &Geometry, n: u32, value: u16) {
    let off = at(g, u64::from(n) + u64::from(n) / 2);
    let mut word = u16::from_le_bytes([img[off], img[off + 1]]);
    if n & 1 == 1 {
        word = (word & 0x000F) | (value << 4);
    } else {
        word = (word & 0xF000) | (value & 0x0FFF);
    }
    img[off..off + 2].copy_from_slice(&word.to_le_bytes());
}

fn set16(img: &mut [u8], g: &Geometry, n: u32, value: u16) {
    let off = at(g, u64::from(n) * 2);
    img[off..off + 2].copy_from_slice(&value.to_le_bytes());
}

fn set32(img: &mut [u8], g: &Geometry, n: u32, value: u32) {
    let off = at(g, u64::from(n) * 4);
    img[off..off + 4].copy_from_slice(&value.to_le_bytes());
}

#[test]
fn entry_fat12_even_and_odd_entries() {
    let g = geom(Kind::Fat12, 100, 2);
    let mut img = image(&g);
    // Neighbours share bytes: 2 and 3 live in bytes 3..6, so a wrong nibble choice mixes them up.
    set12(&mut img, &g, 2, 0x123);
    set12(&mut img, &g, 3, 0xABC);
    set12(&mut img, &g, 4, 0x456);
    set12(&mut img, &g, 5, 0xFFF);
    let img = &img[..];
    assert_eq!(fat::entry(img, &g, 2), Ok(0x123));
    assert_eq!(fat::entry(img, &g, 3), Ok(0xABC));
    assert_eq!(fat::entry(img, &g, 4), Ok(0x456));
    assert_eq!(fat::entry(img, &g, 5), Ok(0xFFF));
    // The raw bytes for 2 and 3: 0x123 | 0xABC << 12 as a little-endian 24-bit group.
    assert_eq!(&img[at(&g, 3)..at(&g, 3) + 3], &[0x23, 0xC1, 0xAB]);
}

#[test]
fn entry_fat12_entry_straddling_a_sector_boundary() {
    // Cluster 341 sits at FAT offset 341 + 170 = 511: its word is the last byte of FAT sector 0 and
    // the first byte of FAT sector 1 (S13).
    let g = geom(Kind::Fat12, 1000, 2);
    let mut img = image(&g);
    set12(&mut img, &g, 340, 0x777);
    set12(&mut img, &g, 341, 0xABC);
    set12(&mut img, &g, 342, 0x555);
    let img = &img[..];
    assert_eq!(341 + 341 / 2, 511);
    assert_eq!(fat::entry(img, &g, 341), Ok(0xABC));
    assert_eq!(fat::entry(img, &g, 340), Ok(0x777));
    assert_eq!(fat::entry(img, &g, 342), Ok(0x555));
}

#[test]
fn entry_fat12_last_entry_may_end_mid_byte() {
    // cluster_count 3: entries 0..=4, the last (4, even) uses 12 bits at offset 6.
    let g = geom(Kind::Fat12, 3, 1);
    let mut img = image(&g);
    set12(&mut img, &g, 4, 0xFF8);
    assert_eq!(fat::entry(&img[..], &g, 4), Ok(0xFF8));
}

#[test]
fn entry_fat16_entry() {
    let g = geom(Kind::Fat16, 5000, 20);
    let mut img = image(&g);
    set16(&mut img, &g, 2, 0x1234);
    set16(&mut img, &g, 3, 0xFFFF);
    set16(&mut img, &g, 255, 0x8001);
    set16(&mut img, &g, 256, 0x0100); // crosses nothing: 512 is a sector start
    let img = &img[..];
    assert_eq!(fat::entry(img, &g, 2), Ok(0x1234));
    assert_eq!(fat::entry(img, &g, 3), Ok(0xFFFF));
    assert_eq!(fat::entry(img, &g, 255), Ok(0x8001));
    assert_eq!(fat::entry(img, &g, 256), Ok(0x0100));
    assert_eq!(fat::entry(img, &g, 4), Ok(0));
}

#[test]
fn entry_fat32_entry_top_bits_masked() {
    let g = geom(Kind::Fat32, 70000, 2200);
    let mut img = image(&g);
    set32(&mut img, &g, 2, 0xF123_4567);
    set32(&mut img, &g, 3, 0x1000_0000);
    set32(&mut img, &g, 4, 0xF000_0000);
    set32(&mut img, &g, 5, 0x0FFF_FFF8);
    set32(&mut img, &g, 6, 0x3FFF_FFF7);
    let img = &img[..];
    assert_eq!(fat::entry(img, &g, 2), Ok(0x0123_4567));
    // 0x10000000 and 0xF0000000 are both free once the top four bits are ignored (S12).
    assert_eq!(fat::entry(img, &g, 3), Ok(0));
    assert_eq!(fat::entry(img, &g, 4), Ok(0));
    assert_eq!(fat::entry(img, &g, 5), Ok(0x0FFF_FFF8));
    assert_eq!(fat::entry(img, &g, 6), Ok(0x0FFF_FFF7));
}

#[test]
fn entry_entry_offset_overflow_refused() {
    let g = geom(Kind::Fat16, 100, 1);
    let img = image(&g);
    let img = &img[..];
    // 0 and 1 are readable, max_cluster is the last entry, anything past it is refused.
    assert_eq!(g.max_cluster(), 101);
    assert!(fat::entry(img, &g, 0).is_ok());
    assert!(fat::entry(img, &g, 1).is_ok());
    assert!(fat::entry(img, &g, 101).is_ok());
    for n in [102, 103, 1 << 31, u32::MAX] {
        assert_eq!(
            fat::entry(img, &g, n),
            Err(Error::Invalid("cluster number"))
        );
        assert_eq!(
            fat::entry_offset(&g, n),
            Err(Error::Invalid("cluster number"))
        );
    }
    // The same at the top of the cluster-number range, for every kind.
    for kind in [Kind::Fat12, Kind::Fat16, Kind::Fat32] {
        let big = geom(kind, u32::MAX, 1);
        assert_eq!(big.max_cluster(), u32::MAX);
        // u32::MAX * 4 does not fit u32 but must neither wrap nor panic: it lies outside the FAT.
        assert_eq!(
            fat::entry(img, &big, u32::MAX),
            Err(Error::Corrupt("fat entry outside the fat"))
        );
    }
}

#[test]
fn entry_outside_the_fat_region_refused_even_if_the_source_has_bytes() {
    // The BPB sizes the FAT at one sector; cluster_count claims more entries than fit. The bytes after
    // the FAT exist in the source (the data area) but must never be read as an entry (S16).
    let mut g = geom(Kind::Fat16, 1000, 1);
    let mut img = image(&g);
    img.resize(4096, 0xEE);
    g.fat_bytes = SECTOR;
    assert!(fat::entry(&img[..], &g, 255).is_ok());
    assert_eq!(
        fat::entry(&img[..], &g, 256),
        Err(Error::Corrupt("fat entry outside the fat"))
    );
    let mut g12 = geom(Kind::Fat12, 1000, 1);
    g12.fat_bytes = SECTOR;
    // Cluster 341 needs bytes 511 and 512 of the FAT: the second is outside a one-sector FAT.
    assert_eq!(
        fat::entry(&img[..], &g12, 341),
        Err(Error::Corrupt("fat entry outside the fat"))
    );
    assert!(fat::entry(&img[..], &g12, 340).is_ok());
}

#[test]
fn entry_source_shorter_than_the_fat_is_truncated() {
    let g = geom(Kind::Fat16, 200, 1);
    let img = image(&g);
    // Cut the image in the middle of entry 10 (FAT offset 20..22).
    let cut = at(&g, 21);
    assert_eq!(fat::entry(&img[..cut], &g, 9), Ok(0));
    assert_eq!(fat::entry(&img[..cut], &g, 10), Err(Error::Truncated));
    assert_eq!(fat::entry(&img[..cut], &g, 50), Err(Error::Truncated));
    let g32 = geom(Kind::Fat32, 70000, 4);
    let img32 = image(&g32);
    assert_eq!(fat::entry(&img32[..at(&g32, 12)], &g32, 2), Ok(0));
    assert_eq!(
        fat::entry(&img32[..at(&g32, 12)], &g32, 3),
        Err(Error::Truncated)
    );
    let g12 = geom(Kind::Fat12, 100, 1);
    let img12 = image(&g12);
    // Entry 2 is at offset 3..5; a source ending after byte 3 cannot hold it.
    assert_eq!(
        fat::entry(&img12[..at(&g12, 4)], &g12, 2),
        Err(Error::Truncated)
    );
}

#[test]
fn entry_first_fat_only_is_read() {
    // Two FATs that disagree: the first one is the answer (the copies are not compared here).
    let mut g = geom(Kind::Fat16, 100, 1);
    g.num_fats = 2;
    let mut img = image(&g);
    img.resize(usize::try_from(FAT_AT + 2 * SECTOR).unwrap(), 0);
    set16(&mut img, &g, 5, 0x0007);
    let second = usize::try_from(FAT_AT + SECTOR).unwrap() + 10;
    img[second..second + 2].copy_from_slice(&0x0009_u16.to_le_bytes());
    assert_eq!(fat::entry(&img[..], &g, 5), Ok(7));
}

#[test]
fn volume_flags_fat16_fat32_and_fat12() {
    let g16 = geom(Kind::Fat16, 5000, 20);
    let mut img = image(&g16);
    set16(&mut img, &g16, 1, 0xFFFF);
    assert_eq!(
        fat::volume_flags(&img[..], &g16),
        Ok(Some(VolumeFlags {
            clean_shutdown: true,
            no_hard_error: true
        }))
    );
    set16(&mut img, &g16, 1, 0x7FFF);
    assert_eq!(
        fat::volume_flags(&img[..], &g16),
        Ok(Some(VolumeFlags {
            clean_shutdown: false,
            no_hard_error: true
        }))
    );
    set16(&mut img, &g16, 1, 0xBFFF);
    assert_eq!(
        fat::volume_flags(&img[..], &g16),
        Ok(Some(VolumeFlags {
            clean_shutdown: true,
            no_hard_error: false
        }))
    );

    let g32 = geom(Kind::Fat32, 70000, 2200);
    let mut img = image(&g32);
    set32(&mut img, &g32, 1, 0x0FFF_FFFF);
    assert_eq!(
        fat::volume_flags(&img[..], &g32),
        Ok(Some(VolumeFlags {
            clean_shutdown: true,
            no_hard_error: true
        }))
    );
    set32(&mut img, &g32, 1, 0x0BFF_FFFF);
    assert_eq!(
        fat::volume_flags(&img[..], &g32),
        Ok(Some(VolumeFlags {
            clean_shutdown: true,
            no_hard_error: false
        }))
    );
    set32(&mut img, &g32, 1, 0x07FF_FFFF);
    assert_eq!(
        fat::volume_flags(&img[..], &g32),
        Ok(Some(VolumeFlags {
            clean_shutdown: false,
            no_hard_error: true
        }))
    );

    let g12 = geom(Kind::Fat12, 100, 1);
    let img = image(&g12);
    assert_eq!(fat::volume_flags(&img[..], &g12), Ok(None));
}

#[test]
fn entry_cluster_numbers_0_and_1_are_not_data_clusters() {
    let g = geom(Kind::Fat16, 100, 1);
    for (n, data) in [(0, false), (1, false), (2, true), (101, true), (102, false)] {
        assert_eq!(g.is_data_cluster(n), data, "{n}");
        assert_eq!(g.cluster_offset(n).is_ok(), data, "{n}");
    }
}

#[test]
fn entry_offsets_that_would_wrap_32_bits_are_outside_the_fat() {
    // N * 2, N * 4 and N + N / 2 each come back to 0 in 32-bit arithmetic for these N.
    for (kind, n) in [
        (Kind::Fat12, 2_863_311_531_u32),
        (Kind::Fat16, 1 << 31),
        (Kind::Fat32, 1 << 30),
    ] {
        let g = geom(kind, u32::MAX, 1);
        assert_eq!(
            fat::entry_offset(&g, n),
            Err(Error::Corrupt("fat entry outside the fat")),
            "{kind:?}"
        );
    }
}
